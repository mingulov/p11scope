//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/plan.rs

use super::*;
use crate::discovery::scan::ScannedModule;
use crate::process::{MountNamespaceId, ProcessViewId};
use p11scope_ebpf_common::{MAX_SLOTS, SlotStats};
use p11scope_manifest::identity::{IdentityKind, ObjectIdentity};
use p11scope_manifest::manifest::*;

#[test]
fn borrowed_projection_metadata_matches_exact_lookups_and_empty_twins() {
    let mut plan = build_from_reconciled_modules(&[scanned_with(TEST_OBJECT, "/owned.so", [0x10])]);
    let slot = plan.slots[0].clone();
    plan.object_identities.insert(
        slot.object,
        TargetObject {
            dev: (8, 1),
            ino: 42,
            sha256: Some("11".repeat(32)),
        },
    );
    let ordinals: Vec<_> = plan.borrowed_ordinals_of(&slot).collect();
    assert_eq!(ordinals, plan.ordinals_of(&slot));
    assert!(!ordinals.is_empty());
    assert_eq!(plan.ordinal_count(&slot), ordinals.len());
    assert!(std::ptr::eq(
        plan.borrowed_target_object_of(&slot).unwrap(),
        plan.object_identities.get(&slot.object).unwrap(),
    ));
    let mut absent = slot.clone();
    absent.file_offset += 1;
    assert_eq!(plan.ordinal_count(&absent), 0);
    assert_eq!(plan.borrowed_ordinals_of(&absent).count(), 0);
    absent.object = PinnedObjectId(u32::MAX);
    assert!(plan.borrowed_target_object_of(&absent).is_none());
}

/// CLI text: an unnamed slot reads as `function #<ordinal>
/// (unnamed)` — a positional handle, never `unknown#<ordinal>`
/// jargon — and `function@0x<offset> (unnamed)` when no ordinal
/// reaches it. Named slots keep their names.
#[test]
fn presented_label_names_unnamed_slots_as_function_number() {
    let unnamed = vec![UNKNOWN_FUNCTION_NAME.to_string()];
    let ordinal = |ordinal| SlotOrdinal {
        table_file_offset: None,
        ordinal,
    };
    assert_eq!(
        presented_label(&unnamed, &[ordinal(12)], 0x250),
        "function #12 (unnamed)"
    );
    assert_eq!(
        presented_label(&unnamed, &[ordinal(5), ordinal(3)], 0x250),
        "function #3 (unnamed)|function #5 (unnamed)"
    );
    assert_eq!(
        presented_label(&unnamed, &[], 0x250),
        "function@0x250 (unnamed)"
    );
    let named = vec!["C_Sign".to_string()];
    assert_eq!(presented_label(&named, &[ordinal(12)], 0x250), "C_Sign");
}

mod manifest_fixtures;
use manifest_fixtures::{manifest_with, rec, resolved};

fn scanned_with(
    key: ObjectKey,
    path: &str,
    offsets: impl IntoIterator<Item = u64>,
) -> ReconciledModule {
    use crate::discovery::scan::{ScannedEntry, ScannedTable};

    let entries: Vec<_> = offsets
        .into_iter()
        .map(|file_offset| ScannedEntry {
            name: "C_Sign",
            object: key,
            object_path: path.into(),
            file_offset,
        })
        .collect();
    let object = PinnedObjectId(key.inode as u32);
    ReconciledModule {
        exports: Default::default(),
        getter_present: false,
        witness_fault: false,
        object,
        entry_objects: vec![vec![object; entries.len()]],
        forward_verified: vec![vec![false; entries.len()]],
        scanned: ScannedModule {
            table_decode_attempted: false,
            key_is_identity: false,
            module_hint: None,
            mapped_identity: None,
            double_loaded: false,
            same_file_loads: 1,
            pre_copy_up: None,
            view: ProcessViewId(0),
            mount_namespace: MountNamespaceId {
                device: 1,
                inode: 1,
            },
            key,
            path: path.into(),
            tables_scan_finished: false,
            tables_decode_stopped: false,
            decoder_abi: Some(p11scope_manifest::elf::ElfAbi::Lp64),
            exports: vec!["C_GetFunctionList".into()],
            tables: vec![ScannedTable {
                version: (2, 40),
                walk: "full",
                entries,
                null_entries: vec![],
                unpinned: vec![],
                address: 0x7000,
                file_offset: Some(0),
                live_return: false,
                manifest_supported: false,
                extension_impossible: false,
            }],
            interfaces: vec![],
        },
    }
}

fn sole_complete_module() -> ReconciledModule {
    let key = TEST_OBJECT;
    let object = PinnedObjectId(key.inode as u32);
    let names: Vec<&'static str> = pkcs11_module::FUNCTION_LIST_FIELDS
        .iter()
        .map(|field| field.name)
        .collect();
    assert_eq!(names.len(), 68);
    let entries: Vec<ScannedEntry> = names
        .into_iter()
        .enumerate()
        .map(|(index, name)| ScannedEntry {
            name,
            object: key,
            object_path: "/opt/p11.so".into(),
            file_offset: 0x1000 + (index as u64) * 8,
        })
        .collect();
    let exports: std::sync::Arc<[(String, u64)]> = std::sync::Arc::from(
        entries
            .iter()
            .map(|entry| (entry.name.to_string(), entry.file_offset))
            .collect::<Vec<_>>(),
    );
    ReconciledModule {
        exports,
        getter_present: false,
        witness_fault: false,
        object,
        entry_objects: vec![vec![object; entries.len()]],
        forward_verified: vec![vec![false; entries.len()]],
        scanned: ScannedModule {
            table_decode_attempted: false,
            key_is_identity: false,
            module_hint: None,
            mapped_identity: None,
            double_loaded: false,
            same_file_loads: 1,
            pre_copy_up: None,
            view: ProcessViewId(0),
            mount_namespace: MountNamespaceId {
                device: 1,
                inode: 1,
            },
            key,
            path: "/opt/p11.so".into(),
            tables_scan_finished: true,
            tables_decode_stopped: false,
            decoder_abi: Some(p11scope_manifest::elf::ElfAbi::Lp64),
            exports: vec!["C_GetFunctionList".into()],
            tables: vec![ScannedTable {
                version: (2, 40),
                walk: "full",
                entries,
                null_entries: vec![],
                unpinned: vec![],
                address: 0x7000,
                file_offset: Some(0),
                live_return: false,
                manifest_supported: false,
                extension_impossible: false,
            }],
            interfaces: vec![],
        },
    }
}

fn sole_scan_semantic(module: &ReconciledModule) -> bool {
    let plan = build_from_sources_scan_authorized(
        std::slice::from_ref(module),
        &[],
        &PinnedObjects::empty(),
    );
    !plan.slots.is_empty() && plan.slots.iter().all(|slot| slot.semantic_authorized)
}

#[test]
fn sole_complete_single_full_table_mints_scan_semantics() {
    let module = sole_complete_module();
    let plan = build_from_sources_scan_authorized(
        std::slice::from_ref(&module),
        &[],
        &PinnedObjects::empty(),
    );
    assert_eq!(plan.slots.len(), 68);
    assert!(
        plan.slots.iter().all(|slot| slot.semantic_authorized),
        "a sole complete 2.x table mints scan semantics without linkage or live return"
    );
}

#[test]
fn standard_layout_scan_table_mints_main_plan_semantics_without_manifest() {
    // No-manifest mechanism attribution (no manifest
    // needed for standard providers): a SoftHSM-shaped standard table —
    // single 2.x function list, full walk, every entry in own code and
    // agreeing with the provider's exports, finished scan — carries
    // semantic authority in the main plan, so profile/trace attribute
    // mechanism ids without --manifest.
    let module = sole_complete_module();
    let plan = build_from_sources(std::slice::from_ref(&module), &[], &PinnedObjects::empty());
    assert_eq!(plan.slots.len(), 68);
    assert!(
        plan.slots.iter().all(|slot| slot.semantic_authorized),
        "standard-layout scan slots carry semantic authority without a manifest"
    );
    let sign_init = plan
        .slots
        .iter()
        .find(|slot| slot.names == ["C_SignInit"])
        .expect("C_SignInit slot");
    assert_ne!(
        sign_init.semantics,
        p11scope_ebpf_common::SlotSemantics::COUNT_ONLY,
        "C_SignInit carries argument semantics for mechanism reads"
    );
    // Mechanism rows: an observed C_SignInit with a mechanism value is attributed.
    let mut state = crate::semantics::State::new(&plan);
    let ev = p11scope_ebpf_common::Event {
        ts_ns: 100,
        duration_ns: 10,
        pid_tgid: 100u64 << 32,
        session: 7,
        mechanism: 0x101,
        rv: 0,
        slot: sign_init.index,
        capture: p11scope_ebpf_common::capture::MECHANISM_VALUE
            | p11scope_ebpf_common::capture::OUTPUT_NON_NULL,
        target_function: p11scope_ebpf_common::FUNCTION_NONE,
        ..p11scope_ebpf_common::Event::default()
    };
    state.observe(&ev);
    assert_eq!(
        state.mechanisms().get(&0x101).map(|stat| stat.calls),
        Some(1),
        "mechanism id from a standard-layout slot is attributed without a manifest"
    );
}

#[test]
fn stale_supported_sole_complete_table_keeps_own_layout_evidence() {
    // Controller ruling 2026-11-12 05:25, clause 1: a stale
    // manifest must not make a verified standard-layout
    // replacement WORSE than having no manifest at all. The
    // fallback proof (`manifest_supported`) lends names; the
    // semantic authority comes from the replacement's OWN sole
    // leg, with the layout basis recorded — never confirmed.
    let mut module = sole_complete_module();
    module.scanned.tables[0].manifest_supported = true;
    let plan = build_from_sources(std::slice::from_ref(&module), &[], &PinnedObjects::empty());
    assert_eq!(plan.slots.len(), 68);
    assert!(
        plan.slots.iter().all(|slot| slot.semantic_authorized),
        "a sole-complete replacement keeps its own authority under a stale manifest"
    );
    assert_eq!(
        plan.standard_layout_evidence(),
        ["sole complete table"],
        "the basis is the replacement's own layout leg, not the stale manifest"
    );
    assert!(
        plan.slots
            .iter()
            .all(|slot| plan.is_standard_layout_slot(slot.index)),
        "stale-supported layout slots stay membership-gated, never confirmed"
    );
}

#[test]
fn stale_supported_nonstandard_table_stays_count_only() {
    // Controller ruling 2026-11-12 05:25, clause 2: the stale
    // manifest itself grants NOTHING. A 67-slot replacement
    // (non-standard count, no layout leg of its own) keeps its
    // fallback lent names but stays count-only.
    let mut module = sole_complete_module();
    module.scanned.tables[0].manifest_supported = true;
    module.scanned.tables[0].entries.pop();
    module.entry_objects[0].pop();
    assert_eq!(module.scanned.tables[0].decoded_slot_count(), 67);
    let plan = build_from_sources(std::slice::from_ref(&module), &[], &PinnedObjects::empty());
    assert_eq!(plan.slots.len(), 67);
    assert!(
        plan.slots.iter().all(|slot| !slot.semantic_authorized
            && slot.semantics == p11scope_ebpf_common::SlotSemantics::COUNT_ONLY),
        "a stale-supported table with no layout leg of its own stays count-only"
    );
    assert!(
        plan.slots.iter().all(|slot| slot.names != ["unknown"]),
        "the stale fallback still lends names so the proof completes"
    );
    assert!(
        plan.standard_layout_evidence().is_empty(),
        "no layout basis is recorded for a stale-only table"
    );
}

fn assert_disagreeing_sole_table_refuses_with_and_without_stale(
    mutate: impl Fn(&mut ReconciledModule),
    agreeing: usize,
    why: &str,
) {
    // F1 toggle (ruling 05:25a): an exports-disagreeing 68-slot
    // replacement refuses identically with and without stale
    // support, in both the main and the scan-authorized lowering.
    // The stale manifest lends names only; the replacement must
    // establish semantic authority independently.
    for stale in [false, true] {
        let mut module = sole_complete_module();
        mutate(&mut module);
        module.scanned.tables[0].manifest_supported = stale;
        for (label, plan) in [
            (
                "main",
                build_from_sources(std::slice::from_ref(&module), &[], &PinnedObjects::empty()),
            ),
            (
                "scan-authorized",
                build_from_sources_scan_authorized(
                    std::slice::from_ref(&module),
                    &[],
                    &PinnedObjects::empty(),
                ),
            ),
        ] {
            let context = format!("{why} ({label}, stale={stale})");
            assert_eq!(plan.slots.len(), 68, "{context}: all entries stay admitted");
            assert_eq!(
                plan.modules[0].tables[0].exports_agreeing,
                Some(agreeing),
                "{context}: the replacement disagrees with its own exports"
            );
            assert_eq!(
                plan.modules[0].tables[0].linkage,
                if stale { "manifest" } else { "heuristic" },
                "{context}: stale support reaches the score"
            );
            assert_plan_count_only(&plan, &context);
            assert!(
                plan.standard_layout_evidence().is_empty(),
                "{context}: no layout basis is recorded for a refused table"
            );
            if stale {
                assert!(
                    plan.slots.iter().all(|slot| slot.names != ["unknown"]),
                    "{context}: the stale fallback still lends names"
                );
            }
        }
    }
}

#[test]
fn stale_supported_sole_table_with_swapped_targets_stays_count_only() {
    // F1 twin (swapped-own-targets): swapping two own-object
    // targets keeps all 68 entries present and unique but breaks
    // per-ordinal export agreement (66/68). The 68-slot sole
    // predicate does not itself require full agreement, so the
    // semantic-eligibility gate must refuse — with stale support
    // exactly as without it.
    assert_disagreeing_sole_table_refuses_with_and_without_stale(
        |module| {
            let entries = &mut module.scanned.tables[0].entries;
            let sign_init = entries
                .iter()
                .position(|entry| entry.name == "C_SignInit")
                .expect("C_SignInit entry");
            let verify = entries
                .iter()
                .position(|entry| entry.name == "C_Verify")
                .expect("C_Verify entry");
            let swapped = entries[sign_init].file_offset;
            entries[sign_init].file_offset = entries[verify].file_offset;
            entries[verify].file_offset = swapped;
        },
        66,
        "swapped-targets sole table",
    );
}

#[test]
fn stale_supported_sole_table_with_missing_export_stays_count_only() {
    // F1 twin (missing-export): dropping one export symbol (67/68)
    // leaves the (d) export and all 68 entries in place, so only
    // export agreement refuses — with stale support exactly as
    // without it.
    assert_disagreeing_sole_table_refuses_with_and_without_stale(
        |module| {
            let exports: Vec<(String, u64)> = module
                .exports
                .iter()
                .filter(|(name, _)| *name != "C_Sign")
                .cloned()
                .collect();
            assert!(
                exports.iter().any(|(name, _)| name == "C_GetFunctionList"),
                "the (d) export stays, so only agreement refuses"
            );
            module.exports = std::sync::Arc::from(exports);
        },
        67,
        "missing-export sole table",
    );
}

#[test]
fn standard_layout_slot_publishes_only_registered_mechanisms() {
    // Membership gate (controller ruling 2026-11-11 clause 2): a
    // mechanism value read through a standard-layout-only slot
    // publishes only as an exact registered CKM_* member; any
    // other value counts without its number and keeps no row.
    let module = sole_complete_module();
    let plan = build_from_sources(std::slice::from_ref(&module), &[], &PinnedObjects::empty());
    let sign_init = plan
        .slots
        .iter()
        .find(|slot| slot.names == ["C_SignInit"])
        .expect("C_SignInit slot");
    assert!(
        plan.is_standard_layout_slot(sign_init.index),
        "sole-complete authority is standard-layout basis, not manifest"
    );
    let event = |mechanism: u64, extra: u32| p11scope_ebpf_common::Event {
        ts_ns: 100,
        duration_ns: 10,
        pid_tgid: 100u64 << 32,
        session: 7,
        mechanism,
        rv: 0,
        slot: sign_init.index,
        capture: p11scope_ebpf_common::capture::MECHANISM_VALUE
            | p11scope_ebpf_common::capture::OUTPUT_NON_NULL
            | extra,
        target_function: p11scope_ebpf_common::FUNCTION_NONE,
        ..p11scope_ebpf_common::Event::default()
    };
    let mut state = crate::semantics::State::new(&plan);
    // Garbage/secret-like word in the mechanism position: never a row.
    state.observe(&event(
        0xCE53_43A9,
        p11scope_ebpf_common::capture::MECHANISM_UNREGISTERED,
    ));
    assert!(
        state.mechanisms().is_empty(),
        "unregistered value through a standard-layout slot keeps no row"
    );
    assert_eq!(
        state
            .semantic_evidence()
            .unregistered_standard_layout_mechanisms,
        1,
        "the gated value is counted without its number"
    );
    // A registered id through the same slot publishes normally.
    state.observe(&event(0x40, 0)); // CKM_SHA256_RSA_PKCS
    let stat = state
        .mechanisms()
        .get(&0x40)
        .expect("registered mechanism row");
    assert_eq!(stat.calls, 1);
    assert!(stat.attributed_standard_layout);
    assert!(!stat.attributed_confirmed);
}

#[test]
fn vendor_shifted_table_stays_count_only_without_manifest() {
    // A vendor-shifted layout (every function sitting one slot
    // away from its standard position) disagrees with the
    // provider's own exports at every ordinal: no layout evidence
    // admits it, so it stays count-only and no argument is read.
    let mut module = sole_complete_module();
    let table = &mut module.scanned.tables[0];
    let offsets: Vec<u64> = table.entries.iter().map(|e| e.file_offset).collect();
    let n = offsets.len();
    for (index, entry) in table.entries.iter_mut().enumerate() {
        entry.file_offset = offsets[(index + 1) % n];
    }
    let plan = build_from_sources(std::slice::from_ref(&module), &[], &PinnedObjects::empty());
    assert!(
        plan.slots.iter().all(|slot| !slot.semantic_authorized),
        "shifted table slots carry no semantic authority"
    );
    assert_eq!(plan.standard_layout_slot_count(), 0);
    assert!(
        plan.slots
            .iter()
            .all(|slot| slot.semantics == p11scope_ebpf_common::SlotSemantics::COUNT_ONLY),
        "shifted table slots stay count-only"
    );
}

#[test]
fn interface_linked_scan_table_mints_main_plan_semantics_without_manifest() {
    // The owner symptom shape (review F4): an exports-vacuous
    // provider (softokn3-like: only the typed getter is exported)
    // whose own exact "PKCS 11" interface record names the table.
    // The sole leg is refused by the 3.x getter presence, so only
    // interface linkage can grant — and it must, in the main plan.
    let mut module = sole_complete_module();
    module.getter_present = true;
    module.exports = std::sync::Arc::from(vec![("C_GetFunctionList".to_string(), 0x1000u64)]);
    module
        .scanned
        .interfaces
        .push(crate::discovery::scan::ScannedInterface {
            index: 0,
            name_class: "exact_standard",
            name_lossy: None,
            name_private: None,
            flags: 0,
            table: Some(0),
        });
    let plan = build_from_sources(std::slice::from_ref(&module), &[], &PinnedObjects::empty());
    assert_eq!(plan.slots.len(), 68);
    assert!(
        plan.slots.iter().all(|slot| slot.semantic_authorized),
        "interface-linked slots carry semantic authority without a manifest"
    );
    assert_eq!(
        plan.standard_layout_evidence(),
        ["interface linkage"],
        "the recorded basis is the linkage leg — the only leg that can grant here"
    );
    let sign_init = plan
        .slots
        .iter()
        .find(|slot| slot.names == ["C_SignInit"])
        .expect("C_SignInit slot");
    assert_ne!(
        sign_init.semantics,
        p11scope_ebpf_common::SlotSemantics::COUNT_ONLY
    );
    assert!(plan.is_standard_layout_slot(sign_init.index));
    let mut state = crate::semantics::State::new(&plan);
    state.observe(&p11scope_ebpf_common::Event {
        ts_ns: 100,
        duration_ns: 10,
        pid_tgid: 100u64 << 32,
        session: 7,
        mechanism: 0x101,
        rv: 0,
        slot: sign_init.index,
        capture: p11scope_ebpf_common::capture::MECHANISM_VALUE
            | p11scope_ebpf_common::capture::OUTPUT_NON_NULL,
        target_function: p11scope_ebpf_common::FUNCTION_NONE,
        ..p11scope_ebpf_common::Event::default()
    });
    assert_eq!(
        state.mechanisms().get(&0x101).map(|stat| stat.calls),
        Some(1),
        "mechanism id from an interface-linked slot is attributed without a manifest"
    );
}

fn interface_linked_module() -> ReconciledModule {
    let mut module = sole_complete_module();
    module.getter_present = true;
    module.exports = std::sync::Arc::from(vec![("C_GetFunctionList".to_string(), 0x1000u64)]);
    module
        .scanned
        .interfaces
        .push(crate::discovery::scan::ScannedInterface {
            index: 0,
            name_class: "exact_standard",
            name_lossy: None,
            name_private: None,
            flags: 0,
            table: Some(0),
        });
    module
}

fn assert_plan_count_only(plan: &AttachPlan, why: &str) {
    assert!(
        plan.slots.iter().all(|slot| !slot.semantic_authorized),
        "{why}: no slot carries semantic authority"
    );
    assert_eq!(plan.standard_layout_slot_count(), 0, "{why}");
    assert!(
        plan.slots
            .iter()
            .all(|slot| slot.semantics == p11scope_ebpf_common::SlotSemantics::COUNT_ONLY),
        "{why}: every slot stays count-only"
    );
}

#[test]
fn interface_linked_table_with_version_mismatch_stays_count_only() {
    // Ruling clause 1 on the linkage path: an exact "PKCS 11"
    // interface record naming the table does not by itself prove
    // the standard layout — the version field must still match
    // the decoded slot count. A 3.0 table decoded at 68 slots
    // without the wider layouts refuted is unproven, linked or not.
    let mut module = interface_linked_module();
    module.scanned.tables[0].version = (3, 0);
    module.scanned.tables[0].extension_impossible = false;
    let plan = build_from_sources(std::slice::from_ref(&module), &[], &PinnedObjects::empty());
    assert_plan_count_only(&plan, "linked table with a version/count mismatch");
}

#[test]
fn interface_linked_short_table_stays_count_only() {
    // Ruling 05:25b twin (non-standard): the linkage record names
    // the table, but 67 entries under a (2, 40) version word fail
    // the clause-1 shape (68), so no slot carries authority. The
    // linked names persist — only the semantic grant is refused.
    let mut module = interface_linked_module();
    let table = &mut module.scanned.tables[0];
    let dropped = table.entries.pop().expect("68 entries");
    assert_eq!(dropped.name, "C_WaitForSlotEvent");
    module.entry_objects[0].pop();
    assert_eq!(module.scanned.tables[0].decoded_slot_count(), 67);
    let plan = build_from_sources(std::slice::from_ref(&module), &[], &PinnedObjects::empty());
    assert_eq!(plan.slots.len(), 67);
    assert_plan_count_only(&plan, "linked table with a short slot count");
    assert!(
        plan.slots.iter().all(|slot| slot.names != ["unknown"]),
        "linkage still names the table; only authority is refused"
    );
    assert!(
        plan.standard_layout_evidence().is_empty(),
        "no layout basis is recorded for a refused table"
    );
}

#[test]
fn interface_linked_table_with_foreign_entry_stays_count_only() {
    // Ruling clause 1 on the linkage path: every retained entry
    // must point into the provider's own object. One entry
    // attaching into another object refuses the whole table —
    // no argument is read through an unproven slot.
    let mut module = interface_linked_module();
    let position = module.scanned.tables[0]
        .entries
        .iter()
        .position(|entry| entry.name == "C_SignInit")
        .expect("C_SignInit entry");
    module.entry_objects[0][position] = PinnedObjectId(43);
    let plan = build_from_sources(std::slice::from_ref(&module), &[], &PinnedObjects::empty());
    assert_plan_count_only(&plan, "linked table with a foreign entry");
}

fn live_return_module() -> ReconciledModule {
    // Only the subset live-return leg can grant here: the 3.x
    // getter presence refuses the sole leg and the getter-export
    // leg refuses a 2.x table beside it, and nothing links.
    let mut module = sole_complete_module();
    module.getter_present = true;
    module.exports = std::sync::Arc::from(vec![("C_GetFunctionList".to_string(), 0x1000u64)]);
    module.scanned.tables[0].live_return = true;
    module
}

#[test]
fn live_return_subset_table_with_version_mismatch_stays_count_only() {
    // The live-return leg carries the same clause-1 core: a
    // returned table whose version disagrees with its decoded
    // slot count is unproven even in the scan-authorized subset.
    let mut module = live_return_module();
    module.scanned.tables[0].version = (3, 0);
    module.scanned.tables[0].extension_impossible = false;
    let plan = build_from_sources_scan_authorized(
        std::slice::from_ref(&module),
        &[],
        &PinnedObjects::empty(),
    );
    assert_plan_count_only(&plan, "live-return table with a version/count mismatch");
}

#[test]
fn live_return_subset_table_with_foreign_entry_stays_count_only() {
    let mut module = live_return_module();
    let position = module.scanned.tables[0]
        .entries
        .iter()
        .position(|entry| entry.name == "C_SignInit")
        .expect("C_SignInit entry");
    module.entry_objects[0][position] = PinnedObjectId(43);
    let plan = build_from_sources_scan_authorized(
        std::slice::from_ref(&module),
        &[],
        &PinnedObjects::empty(),
    );
    assert_plan_count_only(&plan, "live-return table with a foreign entry");
}

#[test]
fn live_return_subset_healthy_table_still_grants_standard_layout() {
    // Healthy twin: a version-consistent own-object table
    // returned by the typed getter keeps its subset grant.
    let module = live_return_module();
    let plan = build_from_sources_scan_authorized(
        std::slice::from_ref(&module),
        &[],
        &PinnedObjects::empty(),
    );
    assert!(
        plan.slots.iter().all(|slot| slot.semantic_authorized),
        "healthy live-return table carries semantic authority in the subset"
    );
    assert_eq!(plan.standard_layout_slot_count(), 68);
}

fn move_entry_aside(module: &mut ReconciledModule, name: &str, unpinned: bool) {
    // Move one retained entry out of `entries` the way decode /
    // reconciliation does: the decoded slot count is preserved
    // (entries + NULL holes + unpinned), only its disposition
    // changes.
    let table = &mut module.scanned.tables[0];
    let position = table
        .entries
        .iter()
        .position(|entry| entry.name == name)
        .expect("entry to move aside");
    let entry = table.entries.remove(position);
    module.entry_objects[0].remove(position);
    module.forward_verified[0].remove(position);
    if unpinned {
        table.unpinned.push(Skipped {
            subject: entry.name.to_string(),
            reason: "target not pinned to a comparable object".into(),
        });
    } else {
        table.null_entries.push(entry.name);
    }
    assert_eq!(
        module.scanned.tables[0].decoded_slot_count(),
        68,
        "the decoded extent is preserved either way"
    );
}

#[test]
fn interface_linked_table_with_unpinned_nonnull_stays_count_only() {
    // Ruling clause 1 requires every non-NULL slot to point into
    // the provider's own executable text. An unpinned record is
    // a non-NULL target that proof never covered, so dropping it
    // cannot establish whole-table layout evidence for its
    // neighbors: the linked leg refuses like sole/getter do.
    let mut module = interface_linked_module();
    move_entry_aside(&mut module, "C_GetInfo", true);
    let plan = build_from_sources(std::slice::from_ref(&module), &[], &PinnedObjects::empty());
    assert_eq!(
        plan.slots.len(),
        67,
        "the usable observations remain available"
    );
    assert_plan_count_only(&plan, "linked table with an unpinned non-NULL entry");
}

#[test]
fn live_return_subset_table_with_unpinned_nonnull_stays_count_only() {
    // The live-return leg carries the same whole-table core: an
    // unusable non-NULL target in the returned extent refuses
    // semantic authority for the remaining slots.
    let mut module = live_return_module();
    move_entry_aside(&mut module, "C_GetInfo", true);
    let plan = build_from_sources_scan_authorized(
        std::slice::from_ref(&module),
        &[],
        &PinnedObjects::empty(),
    );
    assert_eq!(
        plan.slots.len(),
        67,
        "the usable observations remain available"
    );
    assert_plan_count_only(&plan, "live-return table with an unpinned non-NULL entry");
}

#[test]
fn live_return_confirmation_keeps_main_plan_semantics_without_replace() {
    // Static-first episode (v070-static-gap, observed live): the
    // initial scan grants the sole-complete leg and attaches
    // semantic slots; the live C_GetFunctionList return then
    // relabels the same table (live_return) and the rebuilt
    // candidate must confirm — not defeat — the grant, or every
    // capture churns through a detach+reattach static episode.
    let initial = sole_complete_module();
    let mut plan = build_from_sources(std::slice::from_ref(&initial), &[], &PinnedObjects::empty());
    assert_eq!(plan.slots.len(), 68);
    assert!(
        plan.slots
            .iter()
            .all(|slot| slot.semantic_authorized && slot.descriptor_index != 0),
        "the sole-complete scan grants first"
    );
    let mut confirmed = sole_complete_module();
    confirmed.scanned.tables[0].live_return = true;
    // The live publication module never ran a tables scan
    // (`publication_module` sets `tables_scan_finished: false`),
    // so the scan-finished legs cannot grant it — exactly the
    // live rebuilt candidate.
    confirmed.scanned.tables_scan_finished = false;
    let rebuilt = plan.rebuild_from_sources(
        std::slice::from_ref(&confirmed),
        &[],
        &PinnedObjects::empty(),
    );
    assert!(
        rebuilt.slots.iter().all(|slot| slot.semantic_authorized),
        "the confirming live return keeps semantic authority"
    );
    let delta = plan.extend_exact(rebuilt).unwrap();
    assert!(delta.new.is_empty() && delta.retire.is_empty());
    assert!(
        delta.replace.is_empty(),
        "confirmation must not downgrade attached semantic slots"
    );
    assert!(
        plan.slots.iter().all(|slot| slot.descriptor_index != 0),
        "attached descriptors survive the confirmation"
    );
}

#[test]
fn agreeing_live_return_sibling_keeps_main_plan_semantics_without_replace() {
    // Fedora SoftHSM 2.7 shape: the exports table plus its
    // agreeing live C_GetFunctionList return. The sibling
    // confirms the reachable table; it must not read as a rival
    // that downgrades the attached sole-complete grant.
    let initial = sole_complete_module();
    let mut plan = build_from_sources(std::slice::from_ref(&initial), &[], &PinnedObjects::empty());
    assert_eq!(plan.slots.len(), 68);
    assert!(
        plan.slots
            .iter()
            .all(|slot| slot.semantic_authorized && slot.descriptor_index != 0),
        "the sole-complete scan grants first"
    );
    let mut paired = sole_complete_module();
    let mut sibling = paired.scanned.tables[0].clone();
    sibling.live_return = true;
    sibling.address = 0x7f00_0000;
    paired.scanned.tables.push(sibling);
    paired
        .entry_objects
        .push(vec![paired.object; paired.scanned.tables[0].entries.len()]);
    let rebuilt =
        plan.rebuild_from_sources(std::slice::from_ref(&paired), &[], &PinnedObjects::empty());
    assert!(
        rebuilt.slots.iter().all(|slot| slot.semantic_authorized),
        "the agreeing sibling keeps semantic authority"
    );
    let delta = plan.extend_exact(rebuilt).unwrap();
    assert!(delta.new.is_empty() && delta.retire.is_empty());
    assert!(
        delta.replace.is_empty(),
        "an agreeing sibling must not downgrade attached semantic slots"
    );
    assert!(
        plan.slots.iter().all(|slot| slot.descriptor_index != 0),
        "attached descriptors survive the agreeing sibling"
    );
}

#[test]
fn unfinished_rescan_of_verified_table_keeps_semantics_without_replace() {
    // Desktop-Firefox churn (v070-ff-churn, observed live): a
    // metadata-only loader scan restores the retained tables onto a
    // fresh module shell with `tables_scan_finished=false`, and the
    // complete-scan replacement rebuilds the plan from the same
    // verified table. The fresh lowering must still deny it (no
    // finished proof), but the merge carries the verified basis
    // across instead of replacing all 68 slots into count-only
    // (which detaches static probes and reattaches exact pairs).
    let initial = sole_complete_module();
    let mut plan = build_from_sources(std::slice::from_ref(&initial), &[], &PinnedObjects::empty());
    assert_eq!(plan.slots.len(), 68);
    assert!(
        plan.slots
            .iter()
            .all(|slot| slot.semantic_authorized && slot.descriptor_index != 0),
        "the sole-complete scan grants first"
    );
    let mut rescanned = sole_complete_module();
    rescanned.scanned.tables_scan_finished = false;
    let rebuilt = plan.rebuild_from_sources(
        std::slice::from_ref(&rescanned),
        &[],
        &PinnedObjects::empty(),
    );
    assert!(
        rebuilt.slots.iter().all(|slot| !slot.semantic_authorized),
        "the unfinished lowering grants nothing fresh"
    );
    let delta = plan.extend_exact(rebuilt).unwrap();
    assert!(delta.new.is_empty() && delta.retire.is_empty());
    assert!(
        delta.replace.is_empty(),
        "the same verified table keeps its basis across the unfinished rescan"
    );
    assert!(
        plan.slots.iter().all(|slot| slot.descriptor_index != 0),
        "attached descriptors survive the unfinished rescan"
    );
    assert_eq!(
        plan.standard_layout_slot_count(),
        68,
        "the carried slots keep their standard-layout basis"
    );
    // The next finished scan re-grants in place: still no replace.
    let finished = sole_complete_module();
    let rebuilt = plan.rebuild_from_sources(
        std::slice::from_ref(&finished),
        &[],
        &PinnedObjects::empty(),
    );
    let delta = plan.extend_exact(rebuilt).unwrap();
    assert!(
        delta.new.is_empty() && delta.retire.is_empty() && delta.replace.is_empty(),
        "the confirming finished scan changes nothing"
    );
    assert!(
        plan.slots.iter().all(|slot| slot.descriptor_index != 0),
        "attached descriptors survive the confirming scan"
    );
}

/// A getter slot that a scanned table also held keeps its live
/// descriptor when the table retires and only the getter-only
/// manifest still claims it: no replacement detaches the probe
/// (twin: the forged rescan below still replaces).
#[test]
fn a_getter_slot_outliving_its_scanned_table_is_not_replaced() {
    let scanned = sole_complete_module();
    let offset = scanned.scanned.tables[0]
        .entries
        .iter()
        .find(|entry| entry.name == "C_GetFunctionList")
        .expect("C_GetFunctionList entry")
        .file_offset;
    let manifest = getter_only_manifest(&[("C_GetFunctionList", offset)]);
    let lookup = |key: ObjectKey, _: &str| u32::try_from(key.inode).ok().map(PinnedObjectId);
    let mut plan = build_from_test_sources(
        std::slice::from_ref(&scanned),
        std::slice::from_ref(&manifest),
    );
    let getter = plan
        .slots
        .iter()
        .find(|slot| slot.file_offset == offset)
        .cloned()
        .expect("the shared getter slot");
    assert_ne!(getter.descriptor_index, 0, "the scanned table grants first");
    assert_eq!(plan.modules[0].source, "scan+manifest");
    let rebuilt = plan.rebuild_from_sources_with(
        &[],
        std::slice::from_ref(&manifest),
        &[],
        lookup,
        |_, _| true,
        None,
        false,
        plan.admission_policy,
        false,
    );
    let delta = plan.extend_exact(rebuilt).unwrap();
    assert!(delta.replace.is_empty(), "{:?}", delta.replace);
    assert!(delta.new.is_empty(), "{:?}", delta.new);
    assert_eq!(delta.retire.len(), plan.slots.len() - 1);
    let kept = plan
        .slots
        .iter()
        .find(|slot| slot.index == getter.index)
        .expect("kept getter slot");
    assert!(plan.is_active(kept.index));
    assert_eq!(kept.descriptor_index, getter.descriptor_index);
    assert!(
        kept.semantic_authorized,
        "the kept descriptor keeps its authorization"
    );
    plan.validate_slot_index().unwrap();
}

#[test]
fn unfinished_rescan_with_forged_entry_still_replaces() {
    // Failure twin: the unfinished rescan re-proves nothing when the
    // table itself changed — a foreign entry object refuses the whole
    // table, and the merge must still replace into count-only.
    let initial = sole_complete_module();
    let mut plan = build_from_sources(std::slice::from_ref(&initial), &[], &PinnedObjects::empty());
    assert!(
        plan.slots
            .iter()
            .all(|slot| slot.semantic_authorized && slot.descriptor_index != 0),
        "the sole-complete scan grants first"
    );
    let mut forged = sole_complete_module();
    forged.scanned.tables_scan_finished = false;
    let position = forged.scanned.tables[0]
        .entries
        .iter()
        .position(|entry| entry.name == "C_SignInit")
        .expect("C_SignInit entry");
    forged.scanned.tables[0].entries[position].object = ObjectKey {
        inode: 43,
        ..TEST_OBJECT
    };
    let rebuilt =
        plan.rebuild_from_sources(std::slice::from_ref(&forged), &[], &PinnedObjects::empty());
    let delta = plan.extend_exact(rebuilt).unwrap();
    assert!(
        !delta.replace.is_empty(),
        "a forged table must still downgrade attached semantic slots"
    );
    assert!(
        plan.slots.iter().all(|slot| slot.descriptor_index == 0),
        "forged tables leave count-only descriptors behind"
    );
}

#[test]
fn unfinished_rescan_with_second_static_table_still_replaces() {
    // Failure twin: an unfinished scan surfacing a second static table
    // is genuine rivalry, not a re-proof — the replace stands.
    let initial = sole_complete_module();
    let mut plan = build_from_sources(std::slice::from_ref(&initial), &[], &PinnedObjects::empty());
    assert!(
        plan.slots
            .iter()
            .all(|slot| slot.semantic_authorized && slot.descriptor_index != 0),
        "the sole-complete scan grants first"
    );
    let mut rival = sole_complete_module();
    rival.scanned.tables_scan_finished = false;
    let mut sibling = rival.scanned.tables[0].clone();
    sibling.address = 0x7f00_0000;
    rival.scanned.tables.push(sibling);
    rival
        .entry_objects
        .push(vec![rival.object; rival.scanned.tables[0].entries.len()]);
    let rebuilt =
        plan.rebuild_from_sources(std::slice::from_ref(&rival), &[], &PinnedObjects::empty());
    let delta = plan.extend_exact(rebuilt).unwrap();
    assert!(
        !delta.replace.is_empty(),
        "a static rival must still downgrade attached semantic slots"
    );
}

#[test]
fn unfinished_rescan_with_renamed_slot_still_replaces() {
    // Failure twin: the rename breaks table-wide exports agreement,
    // leaving no independent publication evidence (no linkage, live
    // return, or full agreement), so the table is ineligible and
    // re-proves nothing unfinished (ruling 05:25: every input that
    // grants or carries semantics passes the same manifest-free
    // test). The merge still replaces into count-only — the old
    // descriptors must not carry onto slots the new evidence
    // cannot name. (The assumed-finished sole leg still holds
    // structurally — the renamed entry is not a required one — but
    // eligibility refuses before the names gate is reached.)
    let initial = sole_complete_module();
    let mut plan = build_from_sources(std::slice::from_ref(&initial), &[], &PinnedObjects::empty());
    assert!(
        plan.slots
            .iter()
            .all(|slot| slot.semantic_authorized && slot.descriptor_index != 0),
        "the sole-complete scan grants first"
    );
    let mut renamed = sole_complete_module();
    renamed.scanned.tables_scan_finished = false;
    let position = renamed.scanned.tables[0]
        .entries
        .iter()
        .position(|entry| entry.name == "C_Initialize")
        .expect("C_Initialize entry");
    renamed.scanned.tables[0].entries[position].name = "C_Login";
    let rebuilt =
        plan.rebuild_from_sources(std::slice::from_ref(&renamed), &[], &PinnedObjects::empty());
    assert!(
        rebuilt.reproven_unfinished_slots.is_empty(),
        "an ineligible renamed table re-proves nothing unfinished"
    );
    let delta = plan.extend_exact(rebuilt).unwrap();
    assert_eq!(
        delta.replace.len(),
        68,
        "unnamed slots must not inherit verified descriptors"
    );
}

#[test]
fn unfinished_rescan_with_consistent_rename_replaces_only_renamed_slot() {
    // Names-gate twin (stale-port F1 follow-up): the rename is
    // consistent — the new name lands in the scanned table AND the
    // module's own exports — so per-ordinal export agreement holds,
    // the table stays eligible, and the unfinished rescan re-proves
    // every slot. The merge must still refuse the renamed slot
    // alone: its rebuilt name differs from the verified name, so the
    // old descriptor must not carry onto it, while the 67 untouched
    // slots carry. (The table-only rename twin refuses earlier at
    // eligibility with an empty re-proof; this twin reaches the
    // `slot.names == old.names` gate in `extend_exact_prepared`.)
    // `C_Initialize` is not in `SOLE_COMPLETE_REQUIRED_2X`, so the
    // assumed-finished sole leg still holds structurally.
    let initial = sole_complete_module();
    let mut plan = build_from_sources(std::slice::from_ref(&initial), &[], &PinnedObjects::empty());
    assert!(
        plan.slots
            .iter()
            .all(|slot| slot.semantic_authorized && slot.descriptor_index != 0),
        "the sole-complete scan grants first"
    );
    let mut renamed = sole_complete_module();
    renamed.scanned.tables_scan_finished = false;
    let position = renamed.scanned.tables[0]
        .entries
        .iter()
        .position(|entry| entry.name == "C_Initialize")
        .expect("C_Initialize entry");
    let renamed_offset = renamed.scanned.tables[0].entries[position].file_offset;
    renamed.scanned.tables[0].entries[position].name = "C_RenamedInitialize";
    let exports: Vec<(String, u64)> = renamed.scanned.tables[0]
        .entries
        .iter()
        .map(|entry| (entry.name.to_string(), entry.file_offset))
        .collect();
    renamed.exports = std::sync::Arc::from(exports);
    let rebuilt =
        plan.rebuild_from_sources(std::slice::from_ref(&renamed), &[], &PinnedObjects::empty());
    assert_eq!(
        rebuilt.modules[0].tables[0].linkage, "exports",
        "the consistent rename keeps export agreement"
    );
    assert_eq!(
        rebuilt.modules[0].tables[0].exports_agreeing,
        Some(68),
        "every ordinal still agrees with the provider's own exports"
    );
    assert_eq!(
        rebuilt.reproven_unfinished_slots.len(),
        68,
        "an eligible table re-proves every slot unfinished"
    );
    let old_names = plan
        .slots
        .iter()
        .find(|slot| slot.file_offset == renamed_offset)
        .expect("renamed offset attached")
        .names
        .clone();
    let new_names = rebuilt
        .slots
        .iter()
        .find(|slot| slot.file_offset == renamed_offset)
        .expect("renamed offset rebuilt")
        .names
        .clone();
    assert_eq!(old_names, ["C_Initialize"], "the verified name");
    assert_eq!(new_names, ["C_RenamedInitialize"], "the rebuilt name");
    assert_ne!(new_names, old_names, "the rename reaches the names gate");
    let delta = plan.extend_exact(rebuilt).unwrap();
    assert!(delta.new.is_empty() && delta.retire.is_empty());
    assert_eq!(
        delta.replace.len(),
        1,
        "only the renamed slot refuses the carry"
    );
    assert_eq!(
        delta.replace[0].file_offset, renamed_offset,
        "the refused slot is the renamed one"
    );
    assert_eq!(
        plan.slots
            .iter()
            .filter(|slot| slot.descriptor_index == 0)
            .count(),
        1,
        "only the renamed slot loses its descriptor"
    );
    assert_eq!(
        plan.standard_layout_slot_count(),
        67,
        "the carried slots keep their standard-layout basis"
    );
}

#[test]
fn unfinished_first_scan_grants_nothing() {
    // Unknown tables never carry: without a verified basis the
    // unfinished lowering stays count-only on first sight.
    let mut unfinished = sole_complete_module();
    unfinished.scanned.tables_scan_finished = false;
    let plan = build_from_sources(
        std::slice::from_ref(&unfinished),
        &[],
        &PinnedObjects::empty(),
    );
    assert_plan_count_only(&plan, "unfinished first scan");
}

#[test]
fn stale_supported_disagreeing_unfinished_table_stays_count_only_without_carry() {
    // A3 twin (stale-port): a 68-slot stale-manifest replacement
    // whose exports disagree (swapped own-object targets, 66/68
    // agreeing) on an unfinished scan. Owner ruling 05:25: a stale
    // manifest grants NOTHING; only the replacement table's own
    // layout evidence counts. The fresh lowering stays COUNT_ONLY
    // and the unfinished re-proof carries nothing across.
    let mut disagreeing = sole_complete_module();
    let entries = &mut disagreeing.scanned.tables[0].entries;
    let sign_init = entries
        .iter()
        .position(|entry| entry.name == "C_SignInit")
        .expect("C_SignInit entry");
    let verify = entries
        .iter()
        .position(|entry| entry.name == "C_Verify")
        .expect("C_Verify entry");
    let swapped = entries[sign_init].file_offset;
    entries[sign_init].file_offset = entries[verify].file_offset;
    entries[verify].file_offset = swapped;
    disagreeing.scanned.tables[0].manifest_supported = true;
    disagreeing.scanned.tables_scan_finished = false;
    let fresh = build_from_sources(
        std::slice::from_ref(&disagreeing),
        &[],
        &PinnedObjects::empty(),
    );
    assert_eq!(fresh.slots.len(), 68, "all entries stay admitted");
    assert_eq!(
        fresh.modules[0].tables[0].exports_agreeing,
        Some(66),
        "the replacement disagrees with its own exports"
    );
    assert_eq!(
        fresh.modules[0].tables[0].linkage, "manifest",
        "stale support reaches the score"
    );
    assert_plan_count_only(&fresh, "stale disagreeing unfinished table");
    assert!(
        fresh.standard_layout_evidence().is_empty(),
        "no layout basis is recorded for a refused table"
    );
    assert!(
        fresh.slots.iter().all(|slot| slot.names != ["unknown"]),
        "the stale fallback still lends names"
    );
    assert!(
        fresh.reproven_unfinished_slots.is_empty(),
        "a disagreeing stale table re-proves nothing unfinished"
    );
    // Carry: a verified plan meeting the same disagreeing
    // unfinished rescan must downgrade, never carry old descriptors.
    let initial = sole_complete_module();
    let mut plan = build_from_sources(std::slice::from_ref(&initial), &[], &PinnedObjects::empty());
    assert!(
        plan.slots.iter().all(|slot| slot.semantic_authorized),
        "the sole-complete scan grants first"
    );
    let rebuilt = plan.rebuild_from_sources(
        std::slice::from_ref(&disagreeing),
        &[],
        &PinnedObjects::empty(),
    );
    assert!(
        rebuilt.reproven_unfinished_slots.is_empty(),
        "a disagreeing stale rescan carries no re-proof permission"
    );
    let delta = plan.extend_exact(rebuilt).unwrap();
    assert!(
        !delta.replace.is_empty(),
        "a disagreeing stale table must still downgrade attached semantic slots"
    );
    assert!(
        plan.slots.iter().all(|slot| slot.descriptor_index == 0),
        "disagreeing stale tables leave count-only descriptors behind"
    );
    assert_eq!(
        plan.standard_layout_slot_count(),
        0,
        "no carried slot keeps a standard-layout basis"
    );
}

#[test]
fn live_sibling_with_incomplete_return_keeps_static_grant_without_replace() {
    // Fedora pair with an unreconciled live table: the observed
    // return has not bound its entry objects yet, so the
    // live-return leg cannot grant it — but the finished static
    // table still proves the layout (a live sibling confirms
    // rather than disputes), so the attached grant must survive
    // without a detach+reattach static episode.
    let initial = sole_complete_module();
    let mut plan = build_from_sources(std::slice::from_ref(&initial), &[], &PinnedObjects::empty());
    assert_eq!(plan.slots.len(), 68);
    assert!(
        plan.slots
            .iter()
            .all(|slot| slot.semantic_authorized && slot.descriptor_index != 0),
        "the sole-complete scan grants first"
    );
    let mut paired = sole_complete_module();
    let mut sibling = paired.scanned.tables[0].clone();
    sibling.live_return = true;
    sibling.address = 0x7f00_0000;
    paired.scanned.tables.push(sibling);
    paired
        .entry_objects
        .push(vec![paired.object; paired.scanned.tables[0].entries.len()]);
    // The live table is not reconciled yet: one entry sits
    // unpinned, so its clause-1 core fails while the static
    // table's holds (same disposition `move_entry_aside` gives
    // table zero, applied to the sibling).
    let position = paired.scanned.tables[1]
        .entries
        .iter()
        .position(|entry| entry.name == "C_GetInfo")
        .expect("entry to move aside");
    let entry = paired.scanned.tables[1].entries.remove(position);
    paired.entry_objects[1].remove(position);
    paired.scanned.tables[1].unpinned.push(Skipped {
        subject: entry.name.to_string(),
        reason: "target not pinned to a comparable object".into(),
    });
    assert_eq!(
        paired.scanned.tables[1].decoded_slot_count(),
        68,
        "the decoded extent is preserved"
    );
    let rebuilt =
        plan.rebuild_from_sources(std::slice::from_ref(&paired), &[], &PinnedObjects::empty());
    assert!(
        rebuilt.slots.iter().all(|slot| slot.semantic_authorized),
        "the static grant survives an incomplete live sibling"
    );
    let delta = plan.extend_exact(rebuilt).unwrap();
    assert!(delta.new.is_empty() && delta.retire.is_empty());
    assert!(
        delta.replace.is_empty(),
        "an incomplete live sibling must not downgrade attached semantic slots"
    );
    assert!(
        plan.slots.iter().all(|slot| slot.descriptor_index != 0),
        "attached descriptors survive the incomplete live sibling"
    );
}

#[test]
fn interface_linked_table_with_foreign_entry_object_stays_count_only() {
    // The other identity domain of the own-object conjunction:
    // the pinned entry_objects agree, but the entry's own raw
    // object key names a different file. Both domains must
    // prove the provider's own object (r3 F1 twin).
    let mut module = interface_linked_module();
    let position = module.scanned.tables[0]
        .entries
        .iter()
        .position(|entry| entry.name == "C_SignInit")
        .expect("C_SignInit entry");
    module.scanned.tables[0].entries[position].object = ObjectKey {
        inode: 43,
        ..TEST_OBJECT
    };
    let plan = build_from_sources(std::slice::from_ref(&module), &[], &PinnedObjects::empty());
    assert_plan_count_only(&plan, "linked table with a foreign entry object key");
}

#[test]
fn interface_linked_table_with_fully_forged_entry_stays_count_only() {
    // Ruling 05:25b twin (forged): both identity domains agree the
    // entry is foreign — the pointer aims outside the provider and
    // the pinned object disagrees too. Either domain alone already
    // refuses (the foreign_entry twins); the realistic forged
    // pointer refuses as well, keeping its linked name count-only.
    let mut module = interface_linked_module();
    let position = module.scanned.tables[0]
        .entries
        .iter()
        .position(|entry| entry.name == "C_SignInit")
        .expect("C_SignInit entry");
    module.scanned.tables[0].entries[position].object = ObjectKey {
        inode: 43,
        ..TEST_OBJECT
    };
    module.scanned.tables[0].entries[position].object_path = "/opt/other.so".into();
    module.entry_objects[0][position] = PinnedObjectId(43);
    let plan = build_from_sources(std::slice::from_ref(&module), &[], &PinnedObjects::empty());
    assert_plan_count_only(&plan, "linked table with a fully forged entry");
    assert!(
        plan.slots.iter().all(|slot| slot.names != ["unknown"]),
        "linkage still names the table; only authority is refused"
    );
    assert!(
        plan.standard_layout_evidence().is_empty(),
        "no layout basis is recorded for a refused table"
    );
}

#[test]
fn interface_linked_table_with_null_hole_keeps_standard_authority() {
    // A NULL hole is not an unproven non-NULL target: clause 1
    // only constrains non-NULL slots, so the remaining own-text
    // entries keep standard-layout authority (OD35).
    let mut module = interface_linked_module();
    move_entry_aside(&mut module, "C_GetInfo", false);
    let plan = build_from_sources(std::slice::from_ref(&module), &[], &PinnedObjects::empty());
    assert_eq!(plan.slots.len(), 67);
    assert!(
        plan.slots.iter().all(|slot| slot.semantic_authorized),
        "a NULL hole does not refuse the linked grant"
    );
    assert_eq!(plan.standard_layout_slot_count(), 67);
}

fn getter_export_module() -> ReconciledModule {
    // Only the typed-getter-export leg can grant here: a full
    // 3.0 table (92 slots) refuses the 68-slot sole leg, no
    // interface record links it, and nothing returns it live.
    // This is the ordinary-provider shape (OpenSC, p11-kit
    // modules, vendor libraries) publishing only the typed
    // getter: the scanned table agrees per-ordinal with the
    // provider's own exports.
    let key = TEST_OBJECT;
    let object = PinnedObjectId(key.inode as u32);
    let entries: Vec<ScannedEntry> = (0..92)
        .map(|ordinal| ScannedEntry {
            name: pkcs11_module::function_name(ordinal).expect("3.0 ordinals have standard names"),
            object: key,
            object_path: "/opt/p11-3x.so".into(),
            file_offset: 0x1000 + (ordinal as u64) * 8,
        })
        .collect();
    let exports: std::sync::Arc<[(String, u64)]> = std::sync::Arc::from(
        entries
            .iter()
            .map(|entry| (entry.name.to_string(), entry.file_offset))
            .collect::<Vec<_>>(),
    );
    ReconciledModule {
        exports,
        getter_present: true,
        witness_fault: false,
        object,
        entry_objects: vec![vec![object; entries.len()]],
        forward_verified: vec![vec![false; entries.len()]],
        scanned: ScannedModule {
            table_decode_attempted: false,
            key_is_identity: false,
            module_hint: None,
            mapped_identity: None,
            double_loaded: false,
            same_file_loads: 1,
            pre_copy_up: None,
            view: ProcessViewId(0),
            mount_namespace: MountNamespaceId {
                device: 1,
                inode: 1,
            },
            key,
            path: "/opt/p11-3x.so".into(),
            tables_scan_finished: true,
            tables_decode_stopped: false,
            decoder_abi: Some(p11scope_manifest::elf::ElfAbi::Lp64),
            exports: vec!["C_GetFunctionList".into()],
            tables: vec![ScannedTable {
                version: (3, 0),
                walk: "full",
                entries,
                null_entries: vec![],
                unpinned: vec![],
                address: 0x7000,
                file_offset: Some(0),
                live_return: false,
                manifest_supported: false,
                extension_impossible: false,
            }],
            interfaces: vec![],
        },
    }
}

#[test]
fn getter_export_standard_table_publishes_mechanism_names() {
    // Controller override (2026-11-11 20:40): the getter-export
    // leg is the route for ordinary providers that publish only
    // C_GetFunctionList, so a standard 3.x table reached through
    // it carries standard-layout authority and publishes
    // registered mechanism names without a manifest.
    let module = getter_export_module();
    let plan = build_from_sources(std::slice::from_ref(&module), &[], &PinnedObjects::empty());
    assert_eq!(plan.slots.len(), 92);
    assert!(
        plan.slots.iter().all(|slot| slot.semantic_authorized),
        "getter-export table slots carry semantic authority"
    );
    assert_eq!(plan.standard_layout_slot_count(), 92);
    assert_eq!(plan.standard_layout_evidence(), ["typed getter export"]);
    let sign_init = plan
        .slots
        .iter()
        .find(|slot| slot.names == ["C_SignInit"])
        .expect("C_SignInit slot");
    assert!(plan.is_standard_layout_slot(sign_init.index));
    let mut state = crate::semantics::State::new(&plan);
    state.observe(&p11scope_ebpf_common::Event {
        ts_ns: 100,
        duration_ns: 10,
        pid_tgid: 100u64 << 32,
        session: 7,
        mechanism: 0x40, // CKM_SHA256_RSA_PKCS
        rv: 0,
        slot: sign_init.index,
        capture: p11scope_ebpf_common::capture::MECHANISM_VALUE
            | p11scope_ebpf_common::capture::OUTPUT_NON_NULL,
        target_function: p11scope_ebpf_common::FUNCTION_NONE,
        ..p11scope_ebpf_common::Event::default()
    });
    assert_eq!(
        state.mechanisms().get(&0x40).map(|stat| stat.calls),
        Some(1),
        "a registered mechanism read through the getter-export table publishes by name"
    );
}

#[test]
fn getter_export_table_with_version_mismatch_stays_count_only() {
    // Behind the hoisted core: a 3.2 label over a 92-slot extent
    // is not a standard layout (3.2 lays out 104), so the
    // getter-export leg refuses and every slot stays count-only.
    let mut module = getter_export_module();
    module.scanned.tables[0].version = (3, 2);
    let plan = build_from_sources(std::slice::from_ref(&module), &[], &PinnedObjects::empty());
    assert_eq!(plan.slots.len(), 92);
    assert_plan_count_only(&plan, "getter-export table with a version/count mismatch");
}

#[test]
fn getter_export_table_with_unpinned_nonnull_stays_count_only() {
    let mut module = getter_export_module();
    let table = &mut module.scanned.tables[0];
    let position = table
        .entries
        .iter()
        .position(|entry| entry.name == "C_GetInfo")
        .expect("C_GetInfo entry");
    let entry = table.entries.remove(position);
    module.entry_objects[0].remove(position);
    module.forward_verified[0].remove(position);
    module.scanned.tables[0].unpinned.push(Skipped {
        subject: entry.name.to_string(),
        reason: "target not pinned to a comparable object".into(),
    });
    assert_eq!(module.scanned.tables[0].decoded_slot_count(), 92);
    let plan = build_from_sources(std::slice::from_ref(&module), &[], &PinnedObjects::empty());
    assert_eq!(
        plan.slots.len(),
        91,
        "the usable observations remain available"
    );
    assert_plan_count_only(&plan, "getter-export table with an unpinned non-NULL entry");
}

#[test]
fn getter_export_table_with_foreign_entry_stays_count_only() {
    // An entry outside the provider's own text refuses the
    // getter-export grant like every other leg.
    let mut module = getter_export_module();
    let position = module.scanned.tables[0]
        .entries
        .iter()
        .position(|entry| entry.name == "C_SignInit")
        .expect("C_SignInit entry");
    module.entry_objects[0][position] = PinnedObjectId(43);
    let plan = build_from_sources(std::slice::from_ref(&module), &[], &PinnedObjects::empty());
    assert_plan_count_only(&plan, "getter-export table with a foreign entry");
}

fn assert_getter_export_interface_forward_keeps_authority(getter: &str) {
    // Amendment 22:45 2026-11-11: a retained cross-object
    // interface-getter forward keeps the exports-only 3.x grant —
    // bind kept it, so the pinned target's own `.dynsym` defines
    // that same name at that exact offset (ordinary linker
    // interposition under p11-kit-proxy). The verified forward
    // agrees with the provider's exports instead of contradicting
    // them, so all 92 slots authorize via the typed-getter-export
    // leg; the forwarded getter slot itself stays count-only, and
    // every mechanism-published slot stays own-object +
    // unambiguous.
    let mut module = getter_export_module();
    let table = &mut module.scanned.tables[0];
    let position = table
        .entries
        .iter()
        .position(|entry| entry.name == getter)
        .expect("interface getter entry");
    let other_key = ObjectKey {
        device: Device { major: 8, minor: 1 },
        inode: 43,
    };
    table.entries[position].object = other_key;
    table.entries[position].object_path = "/opt/other.so".into();
    module.entry_objects[0][position] = PinnedObjectId(43);
    // The binder's per-entry proof this fixture stands in for:
    // the pinned target's own `.dynsym` defines this same name
    // at this exact offset.
    module.forward_verified[0][position] = true;
    let plan = build_from_sources(std::slice::from_ref(&module), &[], &PinnedObjects::empty());
    assert_eq!(plan.slots.len(), 92);
    assert!(
        plan.slots.iter().all(|slot| slot.semantic_authorized),
        "a verified forwarded {getter} keeps the getter-export grant"
    );
    assert_eq!(plan.standard_layout_slot_count(), 92);
    assert_eq!(plan.standard_layout_evidence(), ["typed getter export"]);
    let (forwarded, local): (Vec<_>, Vec<_>) =
        plan.slots.iter().partition(|slot| slot.names == [getter]);
    assert_eq!(forwarded.len(), 1);
    assert_eq!(
        forwarded[0].semantics,
        p11scope_ebpf_common::SlotSemantics::COUNT_ONLY,
        "the exempted getter slot never reads arguments"
    );
    assert_eq!(forwarded[0].object, PinnedObjectId(43));
    assert_eq!(local.len(), 91);
    for slot in &local {
        assert_eq!(
            slot.object, module.object,
            "every mechanism-published slot stays own-object: {slot:?}"
        );
        assert!(
            !slot.aliased,
            "every mechanism-published slot stays unambiguous"
        );
    }
}

#[test]
fn getter_export_interface_forward_keeps_authority() {
    assert_getter_export_interface_forward_keeps_authority("C_GetInterface");
}

#[test]
fn getter_export_interface_list_forward_keeps_authority() {
    assert_getter_export_interface_forward_keeps_authority("C_GetInterfaceList");
}

#[test]
fn getter_export_table_with_partial_export_agreement_stays_count_only() {
    // Ruling 05:25b twin (exports-disagree): the getter-export leg
    // needs EVERY retained entry to agree per-ordinal with the
    // provider's exports. One dropped export symbol leaves no leg —
    // the 92-slot table refuses sole by count, nothing links it —
    // so every slot stays count-only and unnamed.
    let mut module = getter_export_module();
    let exports: Vec<(String, u64)> = module
        .exports
        .iter()
        .filter(|(name, _)| *name != "C_Sign")
        .cloned()
        .collect();
    module.exports = std::sync::Arc::from(exports);
    let plan = build_from_sources(std::slice::from_ref(&module), &[], &PinnedObjects::empty());
    assert_plan_count_only(&plan, "getter-export table with partial export agreement");
    assert!(
        plan.slots.iter().all(|slot| slot.names == ["unknown"]),
        "no publication evidence names a partially agreeing table"
    );
    assert!(
        plan.standard_layout_evidence().is_empty(),
        "no layout basis is recorded for a refused table"
    );
}

#[test]
fn conservative_rebuild_preserves_standard_layout_basis() {
    // N1: the removal-only rebuild copies old slots one-for-one
    // by position, so the standard-layout basis and its evidence
    // labels must survive the install — losing them would read
    // every gated slot as manifest-confirmed.
    use crate::discovery::identity::GraphStep;
    use crate::semantics_edge::resources::SemanticResourcePool;

    let module = sole_complete_module();
    let old = build_from_sources(std::slice::from_ref(&module), &[], &PinnedObjects::empty());
    assert_eq!(old.standard_layout_slot_count(), 68);
    let expected: BTreeMap<AttachKey, bool> = old
        .slots
        .iter()
        .map(|slot| (AttachKey::of(slot), old.is_standard_layout_slot(slot.index)))
        .collect();
    let surviving = [module];
    let pins = PinnedObjects::empty();
    let mut stable = |object: PinnedObjectId| Some(ModuleId(object.0));
    let pool = SemanticResourcePool::default();
    let reserve = pool.reserver();
    let mut cursor = ConservativePlanCursor::new();
    let mut ready = false;
    for _ in 0..10_000 {
        let sources = ConservativePlanSources::new(&surviving, &[], &pins, false);
        match old
            .poll_conservative_rebuild(sources, &mut stable, &mut cursor, &reserve, 256)
            .expect("conservative rebuild of a surviving module")
        {
            GraphStep::Ready => {
                ready = true;
                break;
            }
            GraphStep::Advanced | GraphStep::Yielded => {}
        }
    }
    assert!(ready, "the conservative rebuild reaches Ready");
    let rebuilt = cursor.plan().expect("ready cursor holds the rebuilt plan");
    assert_eq!(rebuilt.slots.len(), old.slots.len());
    for slot in &rebuilt.slots {
        assert_eq!(
            rebuilt.is_standard_layout_slot(slot.index),
            expected[&AttachKey::of(slot)],
            "basis follows the slot through the conservative rebuild"
        );
    }
    assert_eq!(rebuilt.standard_layout_slot_count(), 68);
    assert_eq!(
        rebuilt.standard_layout_evidence(),
        old.standard_layout_evidence()
    );
}

#[test]
fn tail_excision_remaps_standard_layout_basis() {
    // N1: excising a tail cell renumbers the survivors; the
    // position-keyed basis set must move with them and drop the
    // excised cell's entry.
    let fixture = counter_history_plan(3);
    let mut base =
        AttachPlan::from_slots_with_policy(fixture.slots, AdmissionPolicy::detailed()).unwrap();
    base.modules = fixture.modules;
    let tail_key = AttachKey::of(&base.slots[2]);

    let mut plan = base.clone();
    plan.standard_layout_slots = BTreeSet::from([2]);
    plan.deactivate(1);
    assert_eq!(
        plan.excise_unlinked_tail_cells(1, &BTreeSet::from([0, 1, 99])),
        [0, u32::MAX, 1]
    );
    assert_eq!(AttachKey::of(&plan.slots[1]), tail_key);
    assert!(
        plan.is_standard_layout_slot(1),
        "the basis follows the renumbered slot"
    );
    assert!(!plan.is_standard_layout_slot(0));
    assert_eq!(plan.standard_layout_slot_count(), 1);

    let mut excised_only = base.clone();
    excised_only.standard_layout_slots = BTreeSet::from([1]);
    excised_only.deactivate(1);
    excised_only.excise_unlinked_tail_cells(1, &BTreeSet::from([1]));
    assert_eq!(
        excised_only.standard_layout_slot_count(),
        0,
        "an excised cell leaves no stale basis behind"
    );
    assert!(!excised_only.is_standard_layout_slot(1));
}

#[test]
fn tail_withdrawal_drops_standard_layout_basis_of_withdrawn_cells() {
    let fixture = counter_history_plan(3);
    let mut plan =
        AttachPlan::from_slots_with_policy(fixture.slots, AdmissionPolicy::detailed()).unwrap();
    plan.modules = fixture.modules;
    plan.standard_layout_slots = BTreeSet::from([2]);
    plan.deactivate(1);
    plan.deactivate(2);
    plan.withdraw_unlinked_additions(1);
    assert_eq!(plan.slots.len(), 1);
    assert_eq!(
        plan.standard_layout_slot_count(),
        0,
        "a withdrawn cell leaves no stale basis for a later occupant"
    );
}

#[test]
fn sync_plan_basis_only_change_keeps_mechanism_rows() {
    // N1: the publication gate is evaluated on every observation
    // and rows carry their own basis flags, so a basis-only plan
    // change must not purge semantic state.
    let module = sole_complete_module();
    let plan = build_from_sources(std::slice::from_ref(&module), &[], &PinnedObjects::empty());
    let sign_init = plan
        .slots
        .iter()
        .find(|slot| slot.names == ["C_SignInit"])
        .expect("C_SignInit slot")
        .index;
    let mut state = crate::semantics::State::new(&plan);
    state.observe(&p11scope_ebpf_common::Event {
        ts_ns: 100,
        duration_ns: 10,
        pid_tgid: 100u64 << 32,
        session: 7,
        mechanism: 0x40, // CKM_SHA256_RSA_PKCS
        rv: 0,
        slot: sign_init,
        capture: p11scope_ebpf_common::capture::MECHANISM_VALUE
            | p11scope_ebpf_common::capture::OUTPUT_NON_NULL,
        target_function: p11scope_ebpf_common::FUNCTION_NONE,
        ..p11scope_ebpf_common::Event::default()
    });
    assert_eq!(
        state.mechanisms().get(&0x40).map(|stat| stat.calls),
        Some(1)
    );
    let mut flipped = plan.clone();
    flipped.standard_layout_slots.clear();
    state.sync_plan(&flipped);
    assert_eq!(
        state.mechanisms().get(&0x40).map(|stat| stat.calls),
        Some(1),
        "a basis-only sync keeps the mechanism rows"
    );
}

fn observed_event(slot: u32, mechanism: u64, capture: u32) -> p11scope_ebpf_common::Event {
    p11scope_ebpf_common::Event {
        ts_ns: 100,
        duration_ns: 10,
        pid_tgid: 100u64 << 32,
        session: 7,
        mechanism,
        rv: 0,
        slot,
        capture,
        target_function: p11scope_ebpf_common::FUNCTION_NONE,
        ..p11scope_ebpf_common::Event::default()
    }
}

#[test]
fn rejected_standard_layout_init_never_publishes_via_confirmed_operation() {
    // Mixed authority (per-target merge shape): C_SignInit is
    // standard-layout-only, C_Sign is manifest-confirmed. An
    // unregistered value read at the Init is gated there; the
    // later confirmed operation must not publish it either —
    // publication authority belongs to the slot that read the
    // number, not the slot that later uses the binding.
    let module = sole_complete_module();
    let mut plan = build_from_sources(std::slice::from_ref(&module), &[], &PinnedObjects::empty());
    let slot_named = |plan: &AttachPlan, name: &str| {
        plan.slots
            .iter()
            .find(|slot| slot.names == [name])
            .unwrap_or_else(|| panic!("{name} slot"))
            .index
    };
    let sign_init = slot_named(&plan, "C_SignInit");
    let sign = slot_named(&plan, "C_Sign");
    assert!(plan.is_standard_layout_slot(sign_init));
    plan.standard_layout_slots.remove(&sign);
    assert!(!plan.is_standard_layout_slot(sign), "C_Sign confirmed");
    let init_ev = |mechanism: u64, extra: u32| {
        observed_event(
            sign_init,
            mechanism,
            p11scope_ebpf_common::capture::MECHANISM_VALUE
                | p11scope_ebpf_common::capture::OUTPUT_NON_NULL
                | extra,
        )
    };
    let sign_ev = || observed_event(sign, 0, p11scope_ebpf_common::capture::OUTPUT_NON_NULL);
    let mut state = crate::semantics::State::new(&plan);
    state.observe(&init_ev(
        0xCE53_43A9,
        p11scope_ebpf_common::capture::MECHANISM_UNREGISTERED,
    ));
    state.observe(&sign_ev());
    assert!(
        !state.mechanisms().contains_key(&0xCE53_43A9),
        "gated Init value keeps no global row after a confirmed operation"
    );
    assert!(
        state
            .cgroups()
            .values()
            .all(|stat| !stat.mechanisms.contains_key(&0xCE53_43A9)),
        "gated Init value keeps no cgroup cell"
    );
    assert!(
        state
            .semantic_evidence()
            .unregistered_standard_layout_mechanisms
            >= 1,
        "the gated value is counted without its number"
    );
    // A withheld Init also replaces any earlier binding: a
    // registered Init followed by a gated Init on the same
    // session must not leave the old mechanism active.
    state.observe(&init_ev(0x40, 0)); // CKM_SHA256_RSA_PKCS
    state.observe(&init_ev(
        0xCE53_43A9,
        p11scope_ebpf_common::capture::MECHANISM_UNREGISTERED,
    ));
    let before = state.mechanisms()[&0x40].calls;
    state.observe(&sign_ev());
    assert_eq!(
        state.mechanisms()[&0x40].calls,
        before,
        "the gated Init replaced the earlier binding"
    );
    assert!(!state.mechanisms().contains_key(&0xCE53_43A9));
}

#[test]
fn confirmed_init_mechanism_still_publishes_via_standard_layout_operation() {
    // Reverse authority: a vendor/unknown value read through a
    // manifest-confirmed Init publishes today and keeps
    // publishing through a later standard-layout operation —
    // the gate follows the reading slot, so confirmed behavior
    // is not silently narrowed.
    let module = sole_complete_module();
    let mut plan = build_from_sources(std::slice::from_ref(&module), &[], &PinnedObjects::empty());
    let slot_named = |plan: &AttachPlan, name: &str| {
        plan.slots
            .iter()
            .find(|slot| slot.names == [name])
            .unwrap_or_else(|| panic!("{name} slot"))
            .index
    };
    let sign_init = slot_named(&plan, "C_SignInit");
    let sign = slot_named(&plan, "C_Sign");
    plan.standard_layout_slots.remove(&sign_init);
    assert!(!plan.is_standard_layout_slot(sign_init), "Init confirmed");
    assert!(
        plan.is_standard_layout_slot(sign),
        "operation standard-layout"
    );
    let mut state = crate::semantics::State::new(&plan);
    state.observe(&observed_event(
        sign_init,
        0xCE53_43A9,
        p11scope_ebpf_common::capture::MECHANISM_VALUE
            | p11scope_ebpf_common::capture::OUTPUT_NON_NULL
            | p11scope_ebpf_common::capture::MECHANISM_UNREGISTERED,
    ));
    state.observe(&observed_event(
        sign,
        0,
        p11scope_ebpf_common::capture::OUTPUT_NON_NULL,
    ));
    let stat = state
        .mechanisms()
        .get(&0xCE53_43A9)
        .expect("confirmed Init publishes its vendor mechanism");
    assert_eq!(stat.calls, 2, "Init and operation both recorded");
    assert_eq!(
        state
            .semantic_evidence()
            .unregistered_standard_layout_mechanisms,
        0,
        "nothing was gated: the reading slot was confirmed"
    );
}

#[test]
fn cgroup_mechanism_cells_carry_their_own_attribution_basis() {
    // Per-cgroup basis (review F3): the same mechanism observed
    // through a standard-layout Init in one cgroup and a
    // confirmed Init in another keeps each cgroup's own
    // authority; the merged root row cannot substitute for it.
    let module = sole_complete_module();
    let mut plan = build_from_sources(std::slice::from_ref(&module), &[], &PinnedObjects::empty());
    let slot_named = |plan: &AttachPlan, name: &str| {
        plan.slots
            .iter()
            .find(|slot| slot.names == [name])
            .unwrap_or_else(|| panic!("{name} slot"))
            .index
    };
    let sign_init = slot_named(&plan, "C_SignInit");
    let encrypt_init = slot_named(&plan, "C_EncryptInit");
    assert!(plan.is_standard_layout_slot(sign_init));
    plan.standard_layout_slots.remove(&encrypt_init);
    assert!(
        !plan.is_standard_layout_slot(encrypt_init),
        "confirmed Init"
    );
    let mut state = crate::semantics::State::new(&plan);
    let mut standard_ev = observed_event(
        sign_init,
        0x40, // CKM_SHA256_RSA_PKCS
        p11scope_ebpf_common::capture::MECHANISM_VALUE
            | p11scope_ebpf_common::capture::OUTPUT_NON_NULL,
    );
    standard_ev.cgroup_id = 111;
    state.observe(&standard_ev);
    let mut confirmed_ev = observed_event(
        encrypt_init,
        0x40,
        p11scope_ebpf_common::capture::MECHANISM_VALUE
            | p11scope_ebpf_common::capture::OUTPUT_NON_NULL,
    );
    confirmed_ev.cgroup_id = 222;
    state.observe(&confirmed_ev);
    let standard_cell = state.cgroups()[&111].mechanisms[&0x40];
    assert!(standard_cell.attributed_standard_layout);
    assert!(!standard_cell.attributed_confirmed);
    let confirmed_cell = state.cgroups()[&222].mechanisms[&0x40];
    assert!(confirmed_cell.attributed_confirmed);
    assert!(!confirmed_cell.attributed_standard_layout);
    let root = &state.mechanisms()[&0x40];
    assert!(root.attributed_standard_layout && root.attributed_confirmed);
}

#[test]
fn late_verified_frozen_slots_report_as_unverified() {
    // Review F2 (option (c)): a table verified only after probes
    // linked keeps its frozen count-only cookie, so no mechanism
    // can flow; the slot must still report as unverified instead
    // of silently claiming verified coverage.
    let mut early = sole_complete_module();
    early.scanned.tables_scan_finished = false;
    let mut plan = build_from_sources(std::slice::from_ref(&early), &[], &PinnedObjects::empty());
    assert!(plan.slots.iter().all(|slot| !slot.semantic_authorized));
    let late = sole_complete_module();
    let rebuilt =
        plan.rebuild_from_sources(std::slice::from_ref(&late), &[], &PinnedObjects::empty());
    assert!(rebuilt.slots.iter().all(|slot| slot.semantic_authorized));
    plan.extend_exact(rebuilt).expect("extend onto frozen plan");
    let frozen = plan
        .slots
        .iter()
        .find(|slot| slot.names == ["C_SignInit"])
        .expect("C_SignInit slot");
    assert!(frozen.semantic_authorized, "userspace verified it late");
    assert_eq!(
        frozen.descriptor_index, 0,
        "but its attach cookie stayed count-only"
    );
    assert_eq!(
        plan.semantic_unverified_slot_count(),
        plan.slots.len(),
        "frozen late-verified slots report as unverified"
    );
}

#[test]
fn sole_complete_second_table_refuses() {
    let mut module = sole_complete_module();
    let mut second = module.scanned.tables[0].clone();
    second.address = 0x8000;
    second.file_offset = Some(0x1000);
    module.scanned.tables.push(second);
    module
        .entry_objects
        .push(vec![module.object; module.scanned.tables[0].entries.len()]);
    module
        .forward_verified
        .push(vec![false; module.scanned.tables[0].entries.len()]);
    assert!(
        !sole_scan_semantic(&module),
        "a second table candidate refuses the sole-table grant"
    );
}

#[test]
fn sole_complete_vendor_interface_claim_refuses() {
    let mut module = sole_complete_module();
    module.scanned.interfaces.push(ScannedInterface {
        index: 0,
        name_class: "other",
        name_lossy: None,
        name_private: None,
        flags: 0,
        table: Some(0),
    });
    assert!(
        !sole_scan_semantic(&module),
        "a vendor layout claim on the table refuses the sole-table grant"
    );
}

#[test]
fn sole_complete_known_prefix_walk_refuses() {
    let mut module = sole_complete_module();
    module.scanned.tables[0].walk = "known_prefix";
    assert!(
        !sole_scan_semantic(&module),
        "a non-full walk refuses the sole-table grant"
    );
}

#[test]
fn sole_complete_short_table_refuses() {
    let mut module = sole_complete_module();
    let table = &mut module.scanned.tables[0];
    let dropped = table.entries.pop().expect("68 entries");
    assert_eq!(dropped.name, "C_WaitForSlotEvent");
    module.entry_objects[0].pop();
    module.forward_verified[0].pop();
    let exports: Vec<(String, u64)> = table
        .entries
        .iter()
        .map(|entry| (entry.name.to_string(), entry.file_offset))
        .collect();
    module.exports = std::sync::Arc::from(exports);
    assert!(
        !sole_scan_semantic(&module),
        "a 67-slot table refuses the 68-slot sole-table grant"
    );
}

#[test]
fn sole_complete_verified_forward_exempts() {
    // Amendment 22:45 2026-11-11: a `C_GetFunctionList` entry
    // resolving outside the provider's own object keeps the layout
    // proof — bind kept it, so the pinned target's own `.dynsym`
    // defines that same name at that exact offset (ordinary linker
    // interposition under p11-kit-proxy). The 67 own-object slots
    // gain authority; the forwarded bootstrap slot itself stays
    // count-only (a getter descriptor never reads arguments), and
    // every mechanism-published slot stays own-object + unambiguous.
    let mut module = sole_complete_module();
    let table = &mut module.scanned.tables[0];
    let position = table
        .entries
        .iter()
        .position(|entry| entry.name == "C_GetFunctionList")
        .expect("bootstrap entry");
    let other_key = ObjectKey {
        device: Device { major: 8, minor: 1 },
        inode: 43,
    };
    table.entries[position].object = other_key;
    table.entries[position].object_path = "/opt/other.so".into();
    module.entry_objects[0][position] = PinnedObjectId(43);
    // The binder's per-entry proof this fixture stands in for:
    // the pinned target's own `.dynsym` defines this same name
    // at this exact offset.
    module.forward_verified[0][position] = true;
    assert!(
        sole_scan_semantic(&module),
        "a verified forwarded bootstrap keeps the sole-table grant"
    );
    let plan = build_from_sources(std::slice::from_ref(&module), &[], &PinnedObjects::empty());
    assert_eq!(plan.slots.len(), 68);
    assert!(
        plan.slots.iter().all(|slot| slot.semantic_authorized),
        "the main plan carries the exempted grant for mechanism attribution"
    );
    let (forwarded, local): (Vec<_>, Vec<_>) = plan
        .slots
        .iter()
        .partition(|slot| slot.names == ["C_GetFunctionList"]);
    assert_eq!(forwarded.len(), 1);
    assert_eq!(
        forwarded[0].semantics,
        p11scope_ebpf_common::SlotSemantics::COUNT_ONLY,
        "the exempted bootstrap slot never reads arguments"
    );
    assert_eq!(forwarded[0].object, PinnedObjectId(43));
    assert_eq!(local.len(), 67);
    for slot in &local {
        assert_eq!(
            slot.object, module.object,
            "every mechanism-published slot stays own-object: {slot:?}"
        );
        assert!(
            !slot.aliased,
            "every mechanism-published slot stays unambiguous"
        );
    }
}

#[test]
fn sole_complete_unverified_forward_refuses() {
    // The unverified twin: bind refuses a forward the pinned
    // target's own `.dynsym` does not define at the forwarded
    // offset, moving it aside unpinned — and an unpinned non-NULL
    // slot refuses the whole table, exactly as before.
    let mut module = sole_complete_module();
    move_entry_aside(&mut module, "C_GetFunctionList", true);
    assert!(
        !sole_scan_semantic(&module),
        "an unverified (bind-refused) forward refuses the sole-table grant"
    );
    let plan = build_from_sources(std::slice::from_ref(&module), &[], &PinnedObjects::empty());
    assert_plan_count_only(&plan, "unverified forward");
}

#[test]
fn sole_complete_unverified_retained_forward_refuses() {
    // B5 (2026-11-12): a retained cross-object getter entry
    // the binder did NOT verify — a `ReconciledModule` produced on
    // a path that bypassed bind verification — must not take the
    // verified-forward exemption. Only a binder-verified forward
    // keeps the layout proof; anything else stays count-only,
    // exactly as before the exemption.
    let mut module = sole_complete_module();
    let table = &mut module.scanned.tables[0];
    let position = table
        .entries
        .iter()
        .position(|entry| entry.name == "C_GetFunctionList")
        .expect("bootstrap entry");
    let other_key = ObjectKey {
        device: Device { major: 8, minor: 1 },
        inode: 43,
    };
    table.entries[position].object = other_key;
    table.entries[position].object_path = "/opt/other.so".into();
    module.entry_objects[0][position] = PinnedObjectId(43);
    assert!(
        !sole_scan_semantic(&module),
        "an unverified retained forward refuses the sole-table grant"
    );
    let plan = build_from_sources(std::slice::from_ref(&module), &[], &PinnedObjects::empty());
    assert_plan_count_only(&plan, "unverified retained forward");
}

#[test]
fn sole_complete_required_null_refuses() {
    let mut module = sole_complete_module();
    let table = &mut module.scanned.tables[0];
    let position = table
        .entries
        .iter()
        .position(|entry| entry.name == "C_SignInit")
        .expect("required entry");
    table.entries.remove(position);
    table.null_entries.push("C_SignInit");
    module.entry_objects[0].remove(position);
    module.forward_verified[0].remove(position);
    let exports: Vec<(String, u64)> = table
        .entries
        .iter()
        .map(|entry| (entry.name.to_string(), entry.file_offset))
        .collect();
    module.exports = std::sync::Arc::from(exports);
    assert!(
        !sole_scan_semantic(&module),
        "a NULL required key-operation entry refuses the sole-table grant"
    );
}

#[test]
fn sole_complete_nonrequired_null_still_mints() {
    let mut module = sole_complete_module();
    let table = &mut module.scanned.tables[0];
    let position = table
        .entries
        .iter()
        .position(|entry| entry.name == "C_GetInfo")
        .expect("non-required entry");
    table.entries.remove(position);
    table.null_entries.push("C_GetInfo");
    module.entry_objects[0].remove(position);
    module.forward_verified[0].remove(position);
    let exports: Vec<(String, u64)> = table
        .entries
        .iter()
        .map(|entry| (entry.name.to_string(), entry.file_offset))
        .collect();
    module.exports = std::sync::Arc::from(exports);
    let plan = build_from_sources_scan_authorized(
        std::slice::from_ref(&module),
        &[],
        &PinnedObjects::empty(),
    );
    assert_eq!(plan.slots.len(), 67);
    assert!(
        plan.slots.iter().all(|slot| slot.semantic_authorized),
        "a NULL non-required entry keeps the sole-table grant with no probe there"
    );
}

#[test]
fn sole_complete_missing_getfunctionlist_export_refuses() {
    // The coupled removal is deliberate: dropping only the export
    // symbol would also break full export agreement, refusing via
    // name authorization instead of isolating (d). Removing the
    // entry too keeps agreement complete over the retained entries
    // (`C_GetFunctionList` is not in the required 20, the slot count
    // stays 68 through the NULL hole, and the `C_GetInfo` twin proves
    // a NULL non-required entry mints), so this twin refuses via the
    // (d) export check alone.
    let mut module = sole_complete_module();
    let table = &mut module.scanned.tables[0];
    let position = table
        .entries
        .iter()
        .position(|entry| entry.name == "C_GetFunctionList")
        .expect("getter entry");
    table.entries.remove(position);
    table.null_entries.push("C_GetFunctionList");
    module.entry_objects[0].remove(position);
    module.forward_verified[0].remove(position);
    let exports: Vec<(String, u64)> = table
        .entries
        .iter()
        .map(|entry| (entry.name.to_string(), entry.file_offset))
        .collect();
    assert!(
        !exports.iter().any(|(name, _)| name == "C_GetFunctionList"),
        "the getter export is gone with its entry"
    );
    module.exports = std::sync::Arc::from(exports);
    assert!(
        !sole_scan_semantic(&module),
        "a missing C_GetFunctionList export refuses the sole-table grant"
    );
}

#[test]
fn sole_complete_double_loaded_refuses() {
    let mut module = sole_complete_module();
    module.scanned.double_loaded = true;
    module.scanned.same_file_loads = 2;
    assert!(
        !sole_scan_semantic(&module),
        "a double-loaded file refuses the sole-table grant"
    );
}

#[test]
fn sole_complete_proven_prefix_3x_mints() {
    // A 3.2 label with the proven complete 68-slot legacy prefix
    // (decoder `known_prefix` + `extension_impossible`) mints: the
    // legacy prefix carries the 2.x layout, so the version gate
    // accepts it exactly like a 2.x table.
    let mut module = sole_complete_module();
    module.scanned.tables[0].version = (3, 2);
    module.scanned.tables[0].walk = "known_prefix";
    module.scanned.tables[0].extension_impossible = true;
    let plan = build_from_sources_scan_authorized(
        std::slice::from_ref(&module),
        &[],
        &PinnedObjects::empty(),
    );
    assert_eq!(plan.slots.len(), 68);
    assert!(
        plan.slots.iter().all(|slot| slot.semantic_authorized),
        "a proven 3.x legacy prefix mints the sole-table grant"
    );
}

#[test]
fn sole_complete_unproven_3x_refuses() {
    // The same 3.2 `known_prefix` shape without the prefix proof:
    // the published walk stays `known_prefix`, so the grant refuses.
    let mut module = sole_complete_module();
    module.scanned.tables[0].version = (3, 2);
    module.scanned.tables[0].walk = "known_prefix";
    assert!(
        !sole_scan_semantic(&module),
        "an unproven 3.x prefix refuses the sole-table grant"
    );
}

#[test]
fn sole_complete_full_walk_3x_without_proof_refuses() {
    // The version gate's `extension_impossible` conjunct: a 3.x table
    // reporting a full walk without the prefix proof still refuses.
    // (The decoder never emits this shape today — 3.x full walks are
    // 92/104 slots — but the predicate stays conservative on it.)
    let mut module = sole_complete_module();
    module.scanned.tables[0].version = (3, 2);
    assert!(
        !module.scanned.tables[0].extension_impossible,
        "the helper carries no prefix proof"
    );
    assert!(
        !sole_scan_semantic(&module),
        "a full-walk 3.x table without the prefix proof refuses the grant"
    );
}

#[test]
fn sole_complete_getter_present_refuses() {
    // A 3.x interface getter in any symbol type refuses the
    // legacy-prefix reading the sole-table grant relies on.
    let mut module = sole_complete_module();
    module.getter_present = true;
    assert!(
        !sole_scan_semantic(&module),
        "a 3.x interface getter refuses the sole-table grant"
    );
}

#[test]
fn sole_complete_witness_fault_refuses() {
    // A faulted exports walk may hide a getter or a disagreeing
    // export, so the export witness cannot prove the table.
    let mut module = sole_complete_module();
    module.witness_fault = true;
    assert!(
        !sole_scan_semantic(&module),
        "a faulted export witness refuses the sole-table grant"
    );
}

#[test]
fn sole_complete_unpinned_entry_refuses() {
    // A record reconciliation moved aside stays unusable: the slot
    // count still covers it, but the grant needs every slot bound.
    // The moved entry's export symbol goes with it, so export
    // disagreement cannot also refuse — the twin isolates the
    // unpinned gate.
    let mut module = sole_complete_module();
    let table = &mut module.scanned.tables[0];
    let position = table
        .entries
        .iter()
        .position(|entry| entry.name == "C_GetInfo")
        .expect("non-required entry");
    let entry = table.entries.remove(position);
    module.entry_objects[0].remove(position);
    module.forward_verified[0].remove(position);
    table.unpinned.push(Skipped {
        subject: entry.name.to_string(),
        reason: "target not pinned to a comparable object".into(),
    });
    let exports: Vec<(String, u64)> = module
        .exports
        .iter()
        .filter(|(name, _)| *name != "C_GetInfo")
        .cloned()
        .collect();
    module.exports = std::sync::Arc::from(exports);
    assert!(
        !sole_scan_semantic(&module),
        "an unpinned entry refuses the sole-table grant"
    );
}

#[test]
fn sole_complete_null_interface_claim_refuses() {
    // A null interface record claiming the table refuses like the
    // vendor claim: only an exact-standard linkage proves the layout.
    let mut module = sole_complete_module();
    module.scanned.interfaces.push(ScannedInterface {
        index: 0,
        name_class: "null",
        name_lossy: None,
        name_private: None,
        flags: 0,
        table: Some(0),
    });
    assert!(
        !sole_scan_semantic(&module),
        "a null interface claim refuses the sole-table grant"
    );
}

#[test]
fn sole_complete_unreadable_interface_claim_refuses() {
    // An unreadable interface record claiming the table refuses like
    // the vendor claim: only an exact-standard linkage proves it.
    let mut module = sole_complete_module();
    module.scanned.interfaces.push(ScannedInterface {
        index: 0,
        name_class: "unreadable",
        name_lossy: None,
        name_private: None,
        flags: 0,
        table: Some(0),
    });
    assert!(
        !sole_scan_semantic(&module),
        "an unreadable interface claim refuses the sole-table grant"
    );
}

#[test]
fn sole_complete_partial_export_agreement_refuses() {
    // Every retained entry must agree with the object's exports: one
    // dropped export symbol refuses via name authorization even with
    // all 68 entries present and the (d) export retained.
    let mut module = sole_complete_module();
    let exports: Vec<(String, u64)> = module
        .exports
        .iter()
        .filter(|(name, _)| *name != "C_Sign")
        .cloned()
        .collect();
    assert!(
        exports.iter().any(|(name, _)| name == "C_GetFunctionList"),
        "the (d) export stays, so only agreement refuses"
    );
    module.exports = std::sync::Arc::from(exports);
    assert!(
        !sole_scan_semantic(&module),
        "a missing export agreement refuses the sole-table grant"
    );
}

#[test]
fn sole_complete_heap_resident_table_refuses() {
    // Name authorization needs a file-backed table: a heap-resident
    // table (no version-word file offset) refuses even with all 68
    // entries agreeing.
    let mut module = sole_complete_module();
    module.scanned.tables[0].file_offset = None;
    assert!(
        !sole_scan_semantic(&module),
        "a heap-resident table refuses the sole-table grant"
    );
}

#[test]
fn sole_complete_required_names_match_object_descriptors() {
    let computed: BTreeSet<&str> = pkcs11_module::FUNCTION_LIST_FIELDS
        .iter()
        .map(|field| field.name)
        .filter(|name| crate::kinds::object_descriptor(name).is_some())
        .collect();
    let pinned: BTreeSet<&str> = SOLE_COMPLETE_REQUIRED_2X.into_iter().collect();
    assert_eq!(
        pinned, computed,
        "the sole-table required set tracks the decoder read set"
    );
}

#[test]
fn sole_complete_unfinished_tables_scan_refuses() {
    // "Exactly one table" is only proven when the scan that found one
    // finished with no truncation, I/O, budget or table-cap stop. An
    // otherwise perfect single table from an unfinished scan refuses.
    let mut module = sole_complete_module();
    module.scanned.tables_scan_finished = false;
    assert!(
        !sole_scan_semantic(&module),
        "an unfinished tables scan refuses the sole-table grant"
    );
}

#[test]
fn sole_complete_finished_tables_scan_mints() {
    // Healthy twin: the same single table from a finished scan mints.
    let mut module = sole_complete_module();
    module.scanned.tables_scan_finished = true;
    module.scanned.tables_decode_stopped = false;
    assert!(
        sole_scan_semantic(&module),
        "a finished single-table scan mints the sole-table grant"
    );
}

#[test]
fn native_short_prefix_without_bad_targets_remains_semantically_incomplete() {
    for words in [0, 1, 3, 67] {
        let mut module = scanned_with(
            TEST_OBJECT,
            "/opt/p11.so",
            if words == 0 { vec![] } else { vec![0x10] },
        );
        let table = &mut module.scanned.tables[0];
        for entry in &mut table.entries {
            entry.name = "C_Initialize";
        }
        table.walk = "known_prefix";
        table.live_return = true;
        table.null_entries = pkcs11_module::FUNCTION_LIST_FIELDS
            .iter()
            .take(words)
            .skip(1)
            .map(|field| field.name)
            .collect();
        assert!(table.unpinned.is_empty());
        let plan = build_from_reconciled_modules(std::slice::from_ref(&module));
        assert_eq!(plan.slots.len(), usize::from(words > 0));
        assert_eq!(plan.entries_seen, words);
        assert!(plan.slots.iter().all(|slot| !slot.semantic_authorized));
        let claims =
            semantic_source_claims(std::slice::from_ref(&module), &[], &PinnedObjects::empty());
        assert!(
            claims.incomplete.contains(&module.object),
            "{words} observed words cannot prove the missing tail"
        );
        if words > 0 {
            assert_eq!(plan.slots[0].names, ["C_Initialize"]);
            assert!(claims.providers[&module.object].contains(&AttachKey {
                object: module.object,
                file_offset: 0x10,
            }));
        }
    }
}

#[test]
fn native_complete_all_null_inventory_remains_a_complete_empty_observation() {
    for version in [(2, 40), (3, 0), (3, 1), (3, 2), (4, 19)] {
        let mut module = scanned_with(TEST_OBJECT, "/opt/p11.so", []);
        let table = &mut module.scanned.tables[0];
        table.live_return = true;
        table.version = version;
        table.null_entries = pkcs11_module::FUNCTION_LIST_FIELDS
            .iter()
            .map(|field| field.name)
            .collect();
        let plan = build_from_reconciled_modules(std::slice::from_ref(&module));
        assert!(plan.slots.is_empty());
        assert_eq!(plan.entries_seen, 68);
        let claims = semantic_source_claims(&[module], &[], &PinnedObjects::empty());
        assert!(claims.incomplete.is_empty());
    }
}

/// A 3.2-labelled 68-slot prefix the scan proved complete: the full
/// declared extent was readable with the first structural failure in
/// `68..92`, no 3.x getter is exported, and every retained entry
/// agrees with its export. Every surface publisher reports it `full`.
fn proven_legacy_module() -> ReconciledModule {
    use crate::discovery::scan::ScannedEntry;

    let mut module = scanned_with(TEST_OBJECT, "/opt/p11.so", []);
    module.scanned.tables[0].version = (3, 2);
    module.scanned.tables[0].walk = "known_prefix";
    module.scanned.tables[0].entries = (0..68)
        .map(|ordinal| ScannedEntry {
            name: pkcs11_module::function_name(ordinal).unwrap(),
            object: TEST_OBJECT,
            object_path: "/opt/p11.so".into(),
            file_offset: 0x500 + ordinal as u64 * 8,
        })
        .collect();
    module.scanned.tables[0].extension_impossible = true;
    module.entry_objects = vec![vec![module.object; 68]];
    module.forward_verified = vec![vec![false; 68]];
    module.exports = (0..68)
        .map(|ordinal| {
            (
                pkcs11_module::function_name(ordinal).unwrap().to_string(),
                0x500 + ordinal as u64 * 8,
            )
        })
        .collect();
    module
}

#[test]
fn a_proven_legacy_prefix_is_not_semantically_incomplete() {
    // The scan proof, the plan surface and semantic completeness agree:
    // one proven table is `full` everywhere, never refused as an
    // incomplete provider in one place while reported `full` in another.
    let module = proven_legacy_module();
    let plan = build_from_reconciled_modules(std::slice::from_ref(&module));
    assert_eq!(plan.surfaces.len(), 1);
    assert_eq!(plan.surfaces[0].walk, "full");
    let claims =
        semantic_source_claims(std::slice::from_ref(&module), &[], &PinnedObjects::empty());
    assert!(
        !claims.incomplete.contains(&module.object),
        "a proven prefix is semantically complete"
    );
}

#[test]
fn a_proven_legacy_prefix_with_a_getter_or_a_fault_stays_semantically_incomplete() {
    // The proof's refusals reach semantic completeness too: a getter in
    // any symbol type, or a faulted exports walk, keeps the module in
    // `incomplete` exactly as it keeps the surface `known_prefix`.
    for (getter_present, witness_fault) in [(true, false), (false, true)] {
        let mut module = proven_legacy_module();
        module.getter_present = getter_present;
        module.witness_fault = witness_fault;
        let plan = build_from_reconciled_modules(std::slice::from_ref(&module));
        assert_eq!(plan.surfaces[0].walk, "known_prefix");
        let claims =
            semantic_source_claims(std::slice::from_ref(&module), &[], &PinnedObjects::empty());
        assert!(
            claims.incomplete.contains(&module.object),
            "getter={getter_present} fault={witness_fault} stays incomplete"
        );
    }
}

#[test]
fn a_proven_prefix_linked_by_an_interface_record_publishes_no_full_walk() {
    // An interface record linking the table keeps the raw decoder walk
    // on the table surface too: one table never publishes both `full`
    // and `known_prefix`.
    use crate::discovery::scan::ScannedInterface;

    let mut module = proven_legacy_module();
    module.scanned.interfaces.push(ScannedInterface {
        index: 0,
        name_class: "exact_standard",
        name_lossy: None,
        name_private: None,
        flags: 0,
        table: Some(0),
    });
    let plan = build_from_reconciled_modules(std::slice::from_ref(&module));
    assert_eq!(plan.surfaces.len(), 2);
    assert!(
        plan.surfaces
            .iter()
            .all(|surface| surface.walk == "known_prefix"),
        "no surface publishes full for a linked table: {:?}",
        plan.surfaces
            .iter()
            .map(|surface| &surface.walk)
            .collect::<Vec<_>>()
    );
    let claims =
        semantic_source_claims(std::slice::from_ref(&module), &[], &PinnedObjects::empty());
    assert!(
        claims.incomplete.contains(&module.object),
        "a linked table stays semantically incomplete"
    );
}

fn pinnable_null_manifest() -> Manifest {
    let path = "/bin/true";
    let file = p11scope_manifest::identity::open_object(std::path::Path::new(path)).unwrap();
    let key = p11scope_manifest::identity::mapping_file_key(&file).unwrap();
    let identity = p11scope_manifest::identity::inspect_file(&file)
        .unwrap()
        .identity;
    let mut manifest = manifest_with(
        pkcs11_module::FUNCTION_LIST_FIELDS
            .iter()
            .map(|field| rec(field.name, Resolution::NullPointer))
            .collect(),
    );
    manifest.module_path = path.into();
    manifest.objects[0].path = path.into();
    manifest.objects[0].identity = identity.clone();
    manifest.provenance_objects[0] = ProvenanceObject {
        path: path.into(),
        device_major: key.device_major,
        device_minor: key.device_minor,
        inode: key.inode,
        identity,
    };
    manifest.surfaces[0].version = Some(Version {
        major: 2,
        minor: 40,
    });
    manifest
}

#[test]
fn normalized_historical_full_prefix_has_partial_walk_and_no_complete_authority() {
    let mut manifest = pinnable_null_manifest();
    let pins = crate::discovery::identity::pin_manifest_objects(&manifest).unwrap();
    manifest.surfaces[0].version = Some(Version { major: 2, minor: 0 });
    manifest.surfaces[0].functions.truncate(67);
    let plan = build_from_sources(&[], std::slice::from_ref(&manifest), &pins);
    assert_eq!(plan.surfaces[0].walk, "known_prefix");
    assert_eq!(plan.entries_seen, 67);
    assert!(!crate::manifest_input::selection_surface_usable(
        &manifest.surfaces[0]
    ));
    let claims = semantic_source_claims(&[], &[manifest], &pins);
    assert_eq!(claims.incomplete.len(), 1);
}

#[test]
fn normalized_header_uncertainty_does_not_invent_missing_function_demand() {
    let mut manifest = pinnable_null_manifest();
    let pins = crate::discovery::identity::pin_manifest_objects(&manifest).unwrap();
    manifest.surfaces[0].version = None;
    manifest.surfaces[0].walk = WalkOutcome::Unreadable {
        detail: "version header unavailable".into(),
    };
    let claims = semantic_source_claims(&[], std::slice::from_ref(&manifest), &pins);
    assert!(
        claims.incomplete.is_empty(),
        "all 68 function words are observed"
    );
    assert!(!crate::manifest_input::selection_surface_usable(
        &manifest.surfaces[0]
    ));
    manifest.surfaces[0].functions.pop();
    let claims = semantic_source_claims(&[], &[manifest], &pins);
    assert_eq!(
        claims.incomplete.len(),
        1,
        "a missing function word remains unknown"
    );
}

#[test]
fn manifest_missing_tail_prevents_provider_completeness_but_metadata_does_not() {
    let mut manifest = pinnable_null_manifest();
    manifest.surfaces[0].version = Some(Version {
        major: 0,
        minor: 255,
    });
    manifest.surfaces[0].walk = WalkOutcome::KnownPrefix;
    for interface in [false, true] {
        let mut manifest = manifest.clone();
        let surface_index = usize::from(interface);
        if interface {
            manifest.surfaces[0].source = SurfaceSource::Interface {
                index: 0,
                raw_name_hex: Some("504b4353203131".into()),
                name_lossy: Some("PKCS 11".into()),
                name_error: None,
                flags: 0,
                classification: InterfaceClassification::ExactStandard,
            };
            manifest.surfaces.insert(
                0,
                SurfaceRecord {
                    source: SurfaceSource::LegacyFunctionList,
                    acquisition: Acquisition::Absent,
                    version: None,
                    walk: WalkOutcome::NotWalked,
                    functions: vec![],
                },
            );
            manifest.interface_list = Acquisition::Ok;
        }
        let pins = crate::discovery::identity::pin_manifest_objects(&manifest).unwrap();
        let claims = semantic_source_claims(&[], std::slice::from_ref(&manifest), &pins);
        assert!(
            claims.incomplete.is_empty(),
            "complete common inventory is independent of version metadata"
        );
        manifest.surfaces[surface_index].walk = WalkOutcome::Unreadable {
            detail: "slot 3 unavailable".into(),
        };
        manifest.surfaces[surface_index].functions.truncate(3);
        let pins = crate::discovery::identity::pin_manifest_objects(&manifest).unwrap();
        let claims = semantic_source_claims(&[], &[manifest], &pins);
        assert_eq!(
            claims.incomplete.len(),
            1,
            "observed NULLs cannot certify the unavailable tail"
        );
    }
}

fn scanned_with_heuristic_tables(count: usize) -> ReconciledModule {
    use crate::discovery::scan::{ScannedEntry, ScannedTable};

    let mut scanned = scanned_with(TEST_OBJECT, "/opt/heuristic.so", []);
    let object = scanned.object;
    scanned.scanned.tables = (0..count)
        .map(|index| ScannedTable {
            version: (2, 40),
            walk: "full",
            entries: vec![ScannedEntry {
                name: "C_Sign",
                object: TEST_OBJECT,
                object_path: "/opt/heuristic.so".into(),
                file_offset: index as u64 * 8,
            }],
            null_entries: vec![],
            unpinned: vec![],
            address: 0x7000 + index as u64 * 0x1000,
            file_offset: Some(index as u64 * 0x1000),
            live_return: false,
            manifest_supported: false,
            extension_impossible: false,
        })
        .collect();
    scanned.entry_objects = vec![vec![object]; count];
    scanned.forward_verified = vec![vec![false]; count];
    scanned
}

fn inventory_policy(endpoint_limit: u64) -> AdmissionPolicy {
    AdmissionPolicy::inventory(
        crate::capacity::InventoryBudget::new(
            endpoint_limit,
            endpoint_limit.checked_mul(8).unwrap(),
        )
        .unwrap(),
    )
}

fn inventory_plan(
    slots: Vec<Slot>,
    modules: Vec<ModuleSummary>,
    endpoint_limit: u64,
) -> AttachPlan {
    let mut plan =
        AttachPlan::from_slots_with_policy(slots, inventory_policy(endpoint_limit)).unwrap();
    plan.modules = modules;
    plan.entries_seen = plan.slots.len();
    plan
}

fn object_slot(index: u32, names: &[&str], descriptor_index: u32) -> Slot {
    Slot {
        index,
        descriptor_index,
        object: PinnedObjectId(7),
        object_path: "/opt/p11.so".into(),
        file_offset: 0x1000 + u64::from(index),
        names: names.iter().map(|name| name.to_string()).collect(),
        aliased: names.len() >= 2,
        semantics: crate::kinds::DESCRIPTORS[descriptor_index as usize],
        semantic_authorized: true,
        semantic_ambiguous: false,
        fork_safe: false,
        module_ids: vec![ModuleId(0)],
    }
}

fn object_plan(slots: Vec<Slot>) -> AttachPlan {
    AttachPlan::from_slots_with_policy(slots, AdmissionPolicy::detailed()).unwrap()
}

#[test]
fn counter_policy_conversion_preserves_plan() {
    let mut detailed = object_plan(vec![
        object_slot(0, &["C_SignInit"], 43),
        object_slot(1, &["C_Sign"], 43),
        object_slot(2, &["C_Verify"], 43),
    ]);
    detailed.deactivate(1);
    let budget = crate::capacity::CounterBudget::new(8192).unwrap();
    let converted = detailed.with_counters_policy(budget).unwrap();
    assert!(matches!(
        converted.admission_policy(),
        AdmissionPolicy::Counters(budget) if budget.endpoint_limit() == 8192
    ));
    assert_eq!(converted.slots, detailed.slots);
    assert_eq!(converted.modules, detailed.modules);
    for index in 0..3 {
        assert_eq!(
            converted.is_active(index),
            detailed.is_active(index),
            "activity survives conversion"
        );
    }
    assert!(!converted.is_active(1));
    // Over-budget conversion refuses without mutating the source.
    let tight = crate::capacity::CounterBudget::new(2).unwrap();
    assert!(detailed.with_counters_policy(tight).is_err());
    assert!(matches!(
        detailed.admission_policy(),
        AdmissionPolicy::Detailed(_)
    ));
}

#[test]
fn counter_readmission_demotes_manifest_slots_before_policy_flip() {
    // A Detailed discovery plan over manifest inputs carries
    // semantic slots; counter re-admission must shed the
    // argument-read authority (counters never read arguments)
    // while keeping every slot's identity and names.
    let manifest = manifest_with(vec![resolved("C_Sign", 0x10), resolved("C_Encrypt", 0x20)]);
    let detailed =
        build_from_test_sources_with_policy(&[], &[manifest], AdmissionPolicy::detailed());
    assert!(
        detailed.slots.iter().any(|slot| slot.descriptor_index != 0),
        "precondition: the manifest discovery plan carries semantic slots"
    );
    let mut counters = detailed.clone();
    counters.demote_slots_to_count_only();
    for slot in &counters.slots {
        assert_eq!(slot.descriptor_index, 0, "slot {} demoted", slot.index);
        assert_eq!(slot.semantics, SlotSemantics::COUNT_ONLY);
        assert!(
            !slot.semantic_authorized,
            "slot {} unauthorized",
            slot.index
        );
    }
    assert_eq!(
        counters.slots.len(),
        detailed.slots.len(),
        "demotion keeps every slot"
    );
    for (before, after) in detailed.slots.iter().zip(counters.slots.iter()) {
        assert_eq!(before.index, after.index);
        assert_eq!(before.object, after.object);
        assert_eq!(before.file_offset, after.file_offset);
        assert_eq!(before.names, after.names, "names survive for selection");
        assert_eq!(before.module_ids, after.module_ids);
    }
    let budget = crate::capacity::CounterBudget::new(8192).unwrap();
    let converted = counters.with_counters_policy(budget).unwrap();
    converted
        .validate_slot_index()
        .expect("a demoted plan validates under Counters");
}

#[test]
fn counter_readmission_helper_admits_semantic_slots_under_budget() {
    // The shared re-admission triple both engine sites call: the
    // budget refuses before any mutation, semantic slots demote,
    // the policy flips, and the demoted plan validates.
    let manifest = manifest_with(vec![resolved("C_Sign", 0x10), resolved("C_Encrypt", 0x20)]);
    let mut plan =
        build_from_test_sources_with_policy(&[], &[manifest], AdmissionPolicy::detailed());
    assert!(
        plan.slots.iter().any(|slot| slot.descriptor_index != 0),
        "precondition: the manifest discovery plan carries semantic slots"
    );
    let budget = crate::capacity::CounterBudget::new(8192).unwrap();
    plan.admit_counters_under_budget(budget).unwrap();
    assert!(
        matches!(
            plan.admission_policy(),
            AdmissionPolicy::Counters(kept) if kept == budget
        ),
        "the helper flips to Counters under the budget"
    );
    for slot in &plan.slots {
        assert_eq!(slot.descriptor_index, 0, "slot {} demoted", slot.index);
        assert_eq!(slot.semantics, SlotSemantics::COUNT_ONLY);
        assert!(
            !slot.semantic_authorized,
            "slot {} unauthorized",
            slot.index
        );
    }
    plan.validate_slot_index()
        .expect("a helper-admitted plan validates under Counters");
    // Over-budget admission refuses without mutating the source.
    let manifest = manifest_with(vec![resolved("C_Sign", 0x10), resolved("C_Encrypt", 0x20)]);
    let mut over =
        build_from_test_sources_with_policy(&[], &[manifest], AdmissionPolicy::detailed());
    let before = over.clone();
    let tight_limit = u64::try_from(over.slots.len().saturating_sub(1)).unwrap();
    let tight = crate::capacity::CounterBudget::new(tight_limit).unwrap();
    assert!(over.admit_counters_under_budget(tight).is_err());
    assert_eq!(over.slots, before.slots, "slots untouched on refusal");
    assert!(
        matches!(over.admission_policy(), AdmissionPolicy::Detailed(_)),
        "refusal leaves the Detailed plan untouched"
    );
}

#[test]
fn counter_consumed_adoption_restores_staged_prefix() {
    let rebuilt = object_plan(vec![
        object_slot(0, &["C_SignInit"], 43),
        object_slot(1, &["C_Sign"], 43),
        object_slot(2, &["C_Verify"], 43),
    ]);
    let budget = crate::capacity::CounterBudget::new(8192).unwrap();
    let mut rebuilt = rebuilt.with_counters_policy(budget).unwrap();
    assert_eq!(rebuilt.counter_consumed_end(), 0);
    rebuilt.adopt_counter_consumed(2).unwrap();
    assert_eq!(rebuilt.counter_consumed_end(), 2);
    assert!(rebuilt.adopt_counter_consumed(4).is_err());
    assert_eq!(rebuilt.counter_consumed_end(), 2);
}

#[test]
fn object_producer_plan_eligibility_requires_current_authority() {
    use ObjectSlotEligibility::{Eligible, Refused};
    let plan = object_plan(vec![object_slot(0, &["C_SignInit"], 43)]);
    assert_eq!(
        plan.object_slot_eligibility(0),
        Eligible {
            descriptor_index: 43
        }
    );
    // Missing slots and index/owner bookkeeping refuse without authority.
    assert!(matches!(
        plan.object_slot_eligibility(7),
        Refused {
            reason: SemanticRefusal::IncompleteProvider,
            ..
        }
    ));
    let mut moved = object_plan(vec![object_slot(0, &["C_SignInit"], 43)]);
    moved.slots[0].index = 5;
    assert!(matches!(
        moved.object_slot_eligibility(0),
        Refused {
            reason: SemanticRefusal::IncompleteProvider,
            ..
        }
    ));
    let mut unowned = object_plan(vec![object_slot(0, &["C_SignInit"], 43)]);
    unowned.slots[0].module_ids.clear();
    assert!(matches!(
        unowned.object_slot_eligibility(0),
        Refused {
            reason: SemanticRefusal::IncompleteProvider,
            ..
        }
    ));
    let mut rival = object_plan(vec![object_slot(0, &["C_SignInit"], 43)]);
    rival.slots[0].module_ids.push(ModuleId(1));
    assert!(matches!(
        rival.object_slot_eligibility(0),
        Refused {
            reason: SemanticRefusal::Descriptor,
            ..
        }
    ));
    // Attestation and S1 consistency gate before any protocol reading.
    let mut unattested = object_plan(vec![object_slot(0, &["C_SignInit"], 43)]);
    unattested.slots[0].semantic_authorized = false;
    assert!(matches!(
        unattested.object_slot_eligibility(0),
        Refused {
            reason: SemanticRefusal::Unattested,
            ..
        }
    ));
    let mut vague = object_plan(vec![object_slot(0, &["C_SignInit"], 43)]);
    vague.slots[0].semantic_ambiguous = true;
    assert!(matches!(
        vague.object_slot_eligibility(0),
        Refused {
            reason: SemanticRefusal::Descriptor,
            ..
        }
    ));
    let mut drifted = object_plan(vec![object_slot(0, &["C_SignInit"], 43)]);
    drifted.slots[0].semantics = SlotSemantics::COUNT_ONLY;
    assert!(matches!(
        drifted.object_slot_eligibility(0),
        Refused {
            reason: SemanticRefusal::Descriptor,
            ..
        }
    ));
    let mut wild = object_plan(vec![object_slot(0, &["C_SignInit"], 43)]);
    wild.slots[0].descriptor_index = 105;
    assert!(matches!(
        wild.object_slot_eligibility(0),
        Refused {
            reason: SemanticRefusal::Descriptor,
            ..
        }
    ));
}

#[test]
fn object_producer_plan_eligibility_refuses_count_only_none_and_ambiguous() {
    use crate::kinds::AliasAgreement;
    use ObjectSlotEligibility::{Eligible, Refused};
    // Eligible names never upgrade a frozen count-only slot.
    let plan = object_plan(vec![object_slot(0, &["C_CreateObject"], 0)]);
    assert!(matches!(
        plan.object_slot_eligibility(0),
        Refused {
            reason: SemanticRefusal::Descriptor,
            agreement: AliasAgreement::Agree,
        }
    ));
    // Ordinary functions carry no object protocol.
    let plan = object_plan(vec![object_slot(0, &["C_Sign"], 44)]);
    assert_eq!(
        plan.object_slot_eligibility(0),
        Refused {
            reason: SemanticRefusal::Descriptor,
            agreement: AliasAgreement::Agree,
        }
    );
    // S1 ambiguity, object disagreement and unknown names refuse.
    let plan = object_plan(vec![object_slot(0, &["C_SignInit", "C_VerifyInit"], 43)]);
    assert_eq!(
        plan.object_slot_eligibility(0),
        Refused {
            reason: SemanticRefusal::Descriptor,
            agreement: AliasAgreement::S1Ambiguous,
        }
    );
    let plan = object_plan(vec![object_slot(
        0,
        &["C_DestroyObject", "C_GetObjectSize"],
        23,
    )]);
    assert_eq!(
        plan.object_slot_eligibility(0),
        Refused {
            reason: SemanticRefusal::Descriptor,
            agreement: AliasAgreement::ObjectDisagree,
        }
    );
    let plan = object_plan(vec![object_slot(0, &["C_Nonexistent"], 43)]);
    assert_eq!(
        plan.object_slot_eligibility(0),
        Refused {
            reason: SemanticRefusal::Descriptor,
            agreement: AliasAgreement::S1Ambiguous,
        }
    );
    // Vacuous agreement on empty names grants nothing without a cookie.
    let plan = object_plan(vec![object_slot(0, &[], 0)]);
    assert!(matches!(
        plan.object_slot_eligibility(0),
        Refused {
            reason: SemanticRefusal::Descriptor,
            agreement: AliasAgreement::Agree,
        }
    ));
    // Control: the agreeing alias pair stays eligible.
    let plan = object_plan(vec![object_slot(
        0,
        &["C_VerifyInit", "C_VerifySignatureInit"],
        49,
    )]);
    assert_eq!(
        plan.object_slot_eligibility(0),
        Eligible {
            descriptor_index: 49
        }
    );
}

#[test]
fn object_producer_plan_eligibility_preserves_frozen_cookie_and_rechecks_extensions() {
    use crate::kinds::AliasAgreement;
    use ObjectSlotEligibility::{Eligible, Refused};
    // An agreeing alias added by extension changes the lowest index,
    // but eligibility keeps the frozen cookie.
    let mut plan = object_plan(vec![object_slot(0, &["C_VerifySignatureInit"], 95)]);
    assert_eq!(
        plan.object_slot_eligibility(0),
        Eligible {
            descriptor_index: 95
        }
    );
    plan.slots[0].names.push("C_VerifyInit".into());
    assert_eq!(
        plan.object_slot_eligibility(0),
        Eligible {
            descriptor_index: 95
        }
    );
    // A disagreeing extension is rechecked and refused.
    plan.slots[0].names.push("C_SignInit".into());
    assert_eq!(
        plan.object_slot_eligibility(0),
        Refused {
            reason: SemanticRefusal::Descriptor,
            agreement: AliasAgreement::S1Ambiguous,
        }
    );
    // A cookie whose function left the names refuses.
    let plan = object_plan(vec![object_slot(0, &["C_VerifyInit"], 95)]);
    assert_eq!(
        plan.object_slot_eligibility(0),
        Refused {
            reason: SemanticRefusal::Descriptor,
            agreement: AliasAgreement::Agree,
        }
    );
}

#[test]
fn scanned_interfaces_are_published_as_classified_surfaces() {
    use crate::discovery::scan::ScannedInterface;

    let mut scanned = scanned_with(TEST_OBJECT, "/opt/p11.so", [0x10]);
    scanned.scanned.interfaces.push(ScannedInterface {
        index: 0,
        name_class: "exact_standard",
        name_lossy: None,
        name_private: None,
        flags: 0,
        table: Some(0),
    });

    let plan = build_from_test_sources(&[scanned], &[]);
    assert_eq!(plan.modules[0].interfaces, 1);
    assert_eq!(plan.surfaces.len(), 2);
    assert_eq!(plan.surfaces[1].source, "interface[0] exact_standard");
    assert_eq!(plan.surfaces[1].walk, "full");
    assert_eq!(plan.surfaces[1].acquisition, "ok");
    assert_eq!(plan.surfaces[1].functions, 1);
}

/// A manifest that locates only its table getters: no surface is
/// walked, and the getters name where the code lives.
pub(crate) fn getter_only_manifest(getters: &[(&str, u64)]) -> Manifest {
    let mut m = manifest_with(vec![]);
    m.surfaces.clear();
    m.getters = getters
        .iter()
        .map(|(name, file_offset)| GetterRecord {
            name: (*name).into(),
            resolution: Resolution::Resolved {
                object: 0,
                file_offset: *file_offset,
            },
        })
        .collect();
    m
}

/// The attach window is named whenever a manifest names getters, the
/// mixed shape too; a manifest without getters opens none.
#[test]
fn every_manifest_naming_getters_activates_the_attach_window() {
    use crate::discovery::engine::manifests_name_getters;
    let plain = manifest_with(vec![FunctionRecord {
        name: "C_Initialize".into(),
        resolution: Resolution::Resolved {
            object: 0,
            file_offset: 0x1000,
        },
    }]);
    let mut mixed = plain.clone();
    mixed.getters = getter_only_manifest(&[("C_GetInterface", 0x1b00)]).getters;
    let getter_only = getter_only_manifest(&[("C_GetFunctionList", 0x1a70)]);
    assert!(!manifests_name_getters(&[]));
    assert!(!manifests_name_getters(std::slice::from_ref(&plain)));
    assert!(manifests_name_getters(std::slice::from_ref(&mixed)));
    assert!(manifests_name_getters(&[plain, getter_only]));
}

/// Corroboration targets: a getter-only manifest compares its getters;
/// a mixed manifest compares only its walked functions, so its getter
/// (not a table entry) cannot manufacture a scan Conflict.
#[test]
fn getter_targets_join_corroboration_only_for_getter_only_manifests() {
    use crate::discovery::engine::manifest_target_resolutions;
    let offsets = |m: &Manifest| -> Vec<u64> {
        manifest_target_resolutions(m)
            .into_iter()
            .filter_map(|resolution| match resolution {
                Resolution::Resolved { file_offset, .. } => Some(*file_offset),
                _ => None,
            })
            .collect()
    };
    let getter_only = getter_only_manifest(&[("C_GetFunctionList", 0x1a70)]);
    assert_eq!(offsets(&getter_only), vec![0x1a70]);
    let mut mixed = manifest_with(vec![FunctionRecord {
        name: "C_Initialize".into(),
        resolution: Resolution::Resolved {
            object: 0,
            file_offset: 0x1000,
        },
    }]);
    mixed.getters = getter_only.getters.clone();
    assert!(!crate::manifest_input::is_getter_only(&mixed));
    assert_eq!(offsets(&mixed), vec![0x1000]);
}

#[test]
fn two_getters_at_one_location_are_refused() {
    let m = getter_only_manifest(&[("C_GetFunctionList", 0x1a70), ("C_GetInterface", 0x1a70)]);
    let problems = crate::manifest_input::validate_structure(&m);
    assert!(
        problems.iter().any(|p| p.contains("shares its location")),
        "{problems:?}"
    );
}

/// A getter beside a walked selection table must agree with that
/// table's record of the same function, as with a surface's (twin:
/// the agreeing location raises no such problem).
#[test]
fn a_getter_disagreeing_with_a_selection_table_record_is_refused() {
    let mut m = getter_only_manifest(&[("C_GetInterface", 0x54)]);
    m.selection_evidence
        .tables
        .push(p11scope_manifest::manifest::SelectionTable {
            id: 0,
            version: p11scope_manifest::manifest::Version { major: 3, minor: 0 },
            walk: WalkOutcome::Full,
            functions: vec![resolved("C_GetInterface", 0x50)],
            semantic_authorized: false,
        });
    let disagrees = |m: &Manifest| {
        crate::manifest_input::validate_structure(m)
            .iter()
            .any(|p| p.contains("selection-table record"))
    };
    assert!(disagrees(&m));
    m.getters[0].resolution = Resolution::Resolved {
        object: 0,
        file_offset: 0x50,
    };
    assert!(!disagrees(&m));
}

/// A getter locates code in the manifest's own module: a getter in a
/// listed dependency would hook code the module record does not own
/// (twin: the same getter in the module is accepted).
#[test]
fn a_getter_outside_the_module_object_is_refused() {
    let mut m = getter_only_manifest(&[("C_GetInterface", 0x1b00)]);
    let mut dependency = m.objects[0].clone();
    dependency.id = 1;
    dependency.path = "/opt/libdependency.so".into();
    m.objects.push(dependency);
    let mut provenance = m.provenance_objects[0].clone();
    provenance.path = "/opt/libdependency.so".into();
    provenance.inode += 1;
    m.provenance_objects.push(provenance);
    let outside = |problems: &[String]| problems.iter().any(|p| p.contains("outside the module"));
    assert!(!outside(&crate::manifest_input::validate_structure(&m)));
    m.getters[0].resolution = Resolution::Resolved {
        object: 1,
        file_offset: 0x1b00,
    };
    let problems = crate::manifest_input::validate_structure(&m);
    assert!(outside(&problems), "{problems:?}");
}

#[test]
fn getter_only_manifest_is_a_valid_trusted_input() {
    // All three owner shapes: only the legacy getter, only the
    // interface getter, and both.
    for shape in [
        &[("C_GetFunctionList", 0x1a70)][..],
        &[("C_GetInterface", 0x1b00)][..],
        &[("C_GetFunctionList", 0x1a70), ("C_GetInterface", 0x1b00)][..],
    ] {
        let m = getter_only_manifest(shape);
        assert_eq!(
            crate::manifest_input::validate_structure(&m),
            Vec::<String>::new(),
            "{shape:?}"
        );
        assert!(crate::manifest_input::is_getter_only(&m), "{shape:?}");
        let p = build(&m);
        assert_eq!(p.slots.len(), shape.len(), "{shape:?}: {:?}", p.slots);
        assert!(p.surfaces.is_empty(), "{shape:?}: no walked surface");
        // An honest unwalked legacy surface beside the getters is a
        // getter-only manifest too.
        let mut placeholder = m.clone();
        placeholder.surfaces = manifest_with(vec![]).surfaces;
        placeholder.surfaces[0].acquisition = Acquisition::Absent;
        placeholder.surfaces[0].walk = WalkOutcome::NotWalked;
        assert_eq!(
            crate::manifest_input::validate_structure(&placeholder),
            Vec::<String>::new(),
            "{shape:?}"
        );
        assert!(crate::manifest_input::is_getter_only(&placeholder));
    }
    // Without getters, a manifest still records its legacy surface.
    let mut bare = getter_only_manifest(&[]);
    bare.getters.clear();
    assert!(!crate::manifest_input::is_getter_only(&bare));
    assert!(
        crate::manifest_input::validate_structure(&bare)
            .iter()
            .any(|problem| problem.contains("exactly one legacy acquisition surface"))
    );
    let m = getter_only_manifest(&[("C_GetFunctionList", 0x1a70), ("C_GetInterface", 0x1b00)]);
    // The schema stays additive: a manifest without getters serializes
    // without the field, and a getter manifest round-trips.
    let text = serde_json::to_string(&manifest_with(vec![])).unwrap();
    assert!(!text.contains("getters"), "{text}");
    let text = serde_json::to_string(&m).unwrap();
    assert_eq!(serde_json::from_str::<Manifest>(&text).unwrap(), m);
}

#[test]
fn getter_records_are_validated_like_function_records() {
    let refused = |m: &Manifest, needle: &str| {
        let problems = crate::manifest_input::validate_structure(m);
        assert!(
            problems.iter().any(|problem| problem.contains(needle)),
            "{needle:?} not in {problems:?}"
        );
    };
    refused(
        &getter_only_manifest(&[("C_Initialize", 0x10)]),
        "is not one of C_GetFunctionList, C_GetInterfaceList, C_GetInterface",
    );
    refused(
        &getter_only_manifest(&[("C_GetFunctionList", 0x10), ("C_GetFunctionList", 0x20)]),
        "duplicate getter",
    );
    let mut missing = getter_only_manifest(&[("C_GetFunctionList", 0x10)]);
    missing.getters[0].resolution = Resolution::Resolved {
        object: 7,
        file_offset: 0x10,
    };
    refused(&missing, "refers to missing object id 7");
    let mut unresolved = getter_only_manifest(&[("C_GetFunctionList", 0x10)]);
    unresolved.getters[0].resolution = Resolution::NullPointer;
    refused(&unresolved, "must be resolved");
    // Beside a walked surface the getter must agree with the surface's
    // own record of that function.
    let mut walked = manifest_with(vec![
        resolved("C_Initialize", 0x10),
        resolved("C_Finalize", 0x20),
        resolved("C_GetInfo", 0x30),
        resolved("C_GetFunctionList", 0x40),
    ]);
    walked.getters = vec![GetterRecord {
        name: "C_GetFunctionList".into(),
        resolution: Resolution::Resolved {
            object: 0,
            file_offset: 0x44,
        },
    }];
    refused(
        &walked,
        "disagrees with the surface or selection-table record",
    );
    walked.getters[0].resolution = Resolution::Resolved {
        object: 0,
        file_offset: 0x40,
    };
    assert_eq!(
        crate::manifest_input::validate_structure(&walked),
        Vec::<String>::new()
    );
    // ...and lowers once.
    let p = build(&walked);
    assert_eq!(
        p.slots
            .iter()
            .filter(|slot| slot.names == vec!["C_GetFunctionList"])
            .count(),
        1
    );
}

#[test]
fn getter_only_manifest_lowers_each_getter_to_a_named_slot() {
    let m = getter_only_manifest(&[("C_GetFunctionList", 0x1a70), ("C_GetInterface", 0x1b00)]);
    let p = build(&m);
    assert_eq!(p.modules.len(), 1, "the getters' provider is a module");
    assert_eq!(p.slots.len(), 2, "{:?}", p.slots);
    for (name, file_offset) in [("C_GetFunctionList", 0x1a70), ("C_GetInterface", 0x1b00)] {
        let slot = p
            .slots
            .iter()
            .find(|slot| slot.names == vec![name])
            .unwrap_or_else(|| panic!("no {name} slot: {:?}", p.slots));
        assert_eq!(slot.file_offset, file_offset);
        assert!(!slot.aliased);
        // Count-only: a live table holding the same getter never
        // changes this slot's descriptor.
        assert!(!slot.semantic_authorized, "{name}");
        assert_eq!(slot.descriptor_index, 0, "{name}");
    }
    assert_eq!(p.entries_seen, 2);
}

#[test]
fn one_slot_per_unique_target_and_aliases_flagged() {
    let m = manifest_with(vec![
        resolved("C_Sign", 0x10),
        resolved("C_Verify", 0x20),
        resolved("C_OpenSession", 0x40),
        resolved("C_CancelFunction", 0x30),
        resolved("C_WaitForSlotEvent", 0x30),
    ]);
    let p = build(&m);
    assert_eq!(p.slots.len(), 4, "aliased pair collapses to one slot");
    assert_eq!(p.entries_seen, 5);
    let aliased: Vec<&Slot> = p.slots.iter().filter(|s| s.aliased).collect();
    assert_eq!(aliased.len(), 1);
    assert_eq!(
        aliased[0].names,
        vec!["C_CancelFunction", "C_WaitForSlotEvent"]
    );
    assert!(aliased[0].semantic_ambiguous);
    assert_eq!(aliased[0].semantics, SlotSemantics::COUNT_ONLY);
    // Slot indices are dense and start at zero.
    let idx: Vec<u32> = p.slots.iter().map(|s| s.index).collect();
    assert_eq!(idx, vec![0, 1, 2, 3]);
    // Assert C_OpenSession slot gets the exact descriptor.
    let open_session_slot = p
        .slots
        .iter()
        .find(|s| s.names == vec!["C_OpenSession"])
        .unwrap();
    assert_eq!(
        open_session_slot.semantics,
        crate::kinds::descriptor("C_OpenSession").unwrap()
    );
    // The manifest is one module, and aliasing inside it is not module ambiguity.
    assert_eq!(p.modules.len(), 1);
    assert_eq!(p.modules[0].source, "manifest");
    assert_eq!(p.module_ambiguous, 0);
    for slot in &p.slots {
        assert_eq!(slot.module_ids, vec![ModuleId(0)]);
        assert_eq!(slot.object_path, "/opt/p11.so");
        assert_eq!(slot.object, PinnedObjectId(0));
    }
}

#[test]
fn scan_only_target_is_unverified_and_count_only() {
    let scanned = scanned_with(TEST_OBJECT, "/opt/p11.so", [0x10]);

    let plan = build_from_reconciled_modules(std::slice::from_ref(&scanned));

    assert_eq!(plan.slots.len(), 1);
    assert_eq!(plan.entries_seen, 1);
    // Task 1.3 mislabel guard: the unlinked table's ordinal label is a
    // positional guess, never presented as a PKCS#11 name.
    assert_eq!(plan.slots[0].names, ["unknown"]);
    assert_eq!(plan.slots[0].semantics, SlotSemantics::COUNT_ONLY);
    assert!(!plan.slots[0].semantic_authorized);
    assert!(
        plan.slots[0].semantic_ambiguous,
        "an unnamed slot cannot resolve one descriptor"
    );
}

#[test]
fn identical_scan_and_manifest_claim_counts_one_entry() {
    let scanned = scanned_with(TEST_OBJECT, "/opt/p11.so", [0x10]);
    let manifest = manifest_with(vec![resolved("C_Sign", 0x10)]);

    let plan = build_from_test_sources(
        std::slice::from_ref(&scanned),
        std::slice::from_ref(&manifest),
    );

    assert_eq!(plan.modules.len(), 1);
    assert_eq!(plan.modules[0].tables.len(), 2, "both sources stay visible");
    assert_eq!(plan.slots.len(), 1);
    assert_eq!(plan.entries_seen, 1, "one published table position");
    assert!(plan.slots[0].semantic_authorized);
    assert_eq!(
        plan.slots[0].semantics,
        crate::kinds::descriptor("C_Sign").unwrap()
    );
}

#[test]
fn unlinked_scan_label_is_not_a_rival_claim_against_the_manifest() {
    // Task 1.3: an unlinked table's ordinal label carries no information,
    // so it cannot dispute the manifest's operator-authoritative name —
    // `unknown` is transparent, never a rival claim.
    let scanned = scanned_with(TEST_OBJECT, "/opt/p11.so", [0x10]);
    let manifest = manifest_with(vec![resolved("C_Login", 0x10)]);

    let plan = build_from_test_sources(
        std::slice::from_ref(&scanned),
        std::slice::from_ref(&manifest),
    );

    assert_eq!(plan.slots.len(), 1);
    assert_eq!(plan.slots[0].names, ["C_Login"]);
    assert!(plan.slots[0].semantic_authorized);
    assert_eq!(
        plan.slots[0].semantics,
        crate::kinds::descriptor("C_Login").unwrap()
    );
    assert!(!plan.slots[0].semantic_ambiguous);
}

#[test]
fn linked_scan_label_disputing_the_manifest_stays_count_only() {
    // The safety property the unlinked case retires survives where it has
    // teeth: two AUTHORIZED names disagreeing about one target stay
    // unresolvable, counted but never attributed. The scan side is a
    // full standard-layout linked table (the only linked shape the
    // ruling admits); the manifest disputes its C_Sign target.
    let scanned = interface_linked_module();
    let sign_offset = scanned.scanned.tables[0]
        .entries
        .iter()
        .find(|entry| entry.name == "C_Sign")
        .expect("C_Sign entry")
        .file_offset;
    let manifest = manifest_with(vec![resolved("C_Login", sign_offset)]);

    let plan = build_from_test_sources(
        std::slice::from_ref(&scanned),
        std::slice::from_ref(&manifest),
    );

    let slot = plan
        .slots
        .iter()
        .find(|slot| slot.names == ["C_Login", "C_Sign"])
        .expect("disputed slot");
    // Owner 2026-11-11 (no manifest needed for standard providers):
    // the linked scan claim is now authorized like the manifest
    // claim, so both claims are authorized; the dispute still
    // resolves to count-only through the ambiguous descriptor.
    assert!(slot.semantic_authorized);
    assert_eq!(slot.semantics, SlotSemantics::COUNT_ONLY);
    assert!(slot.semantic_ambiguous);
}

#[test]
fn unlinked_scan_slot_names_its_heuristic_reason() {
    // An unlinked heuristic table proves no publication (no interface
    // linkage, live return, manifest, or export proof), so its slots
    // stay unknown — with the named reason, never a bare unknown.
    let scanned = scanned_with(TEST_OBJECT, "/opt/p11.so", [0x10]);
    let plan = build_from_test_sources(std::slice::from_ref(&scanned), &[]);

    assert_eq!(plan.slots.len(), 1);
    assert_eq!(plan.slots[0].names, [UNKNOWN_FUNCTION_NAME]);
    assert_eq!(
        plan.unnamed_reasons_of(&plan.slots[0]),
        [UnprovenNames::HeuristicTable.token()]
    );
}

#[test]
fn unmatched_selection_slot_names_its_selection_reason() {
    // A selection table no exact-standard v3 query proved stays
    // unknown with the selection reason.
    let object = PinnedObjectId(7);
    let allocated = exact_plan(vec![], vec![exact_module(0, object)]);
    let mut plan = allocated.clone();
    plan.add_selection_table(
        &allocated,
        ModuleId(0),
        [selection_target(object, 0x10, UNKNOWN_FUNCTION_NAME)],
    )
    .unwrap();

    assert_eq!(plan.slots.len(), 1);
    assert_eq!(plan.slots[0].names, [UNKNOWN_FUNCTION_NAME]);
    assert_eq!(
        plan.unnamed_reasons_of(&plan.slots[0]),
        [UnprovenNames::SelectionWithoutStandardProof.token()]
    );
}

#[test]
fn selection_claim_on_a_named_sibling_keeps_the_retired_unknown_reason() {
    // With a retired unknown slot and an active named slot sharing
    // one AttachKey, a selection claim that touches the named slot
    // must not strip the unknown sibling's reason: the retired row
    // keeps rendering, so the entry stays for it.
    let object = PinnedObjectId(7);
    let base = exact_plan(vec![], vec![exact_module(0, object)]);
    let candidate = |name: &'static str, file_offset: u64| {
        let mut plan = base.clone();
        let allocated = plan.clone();
        plan.add_selection_table(
            &allocated,
            ModuleId(0),
            [selection_target(object, file_offset, name)],
        )
        .unwrap();
        plan
    };

    let mut plan = candidate(UNKNOWN_FUNCTION_NAME, 0x10);
    plan.extend_exact(candidate(UNKNOWN_FUNCTION_NAME, 0x20))
        .unwrap();
    plan.extend_exact(candidate("C_Login", 0x10)).unwrap();
    assert_eq!(plan.slots.len(), 3);
    assert_eq!(AttachKey::of(&plan.slots[0]), AttachKey::of(&plan.slots[2]));

    let snapshot = plan.clone();
    plan.add_selection_table(
        &snapshot,
        ModuleId(0),
        [selection_target(object, 0x10, "C_Login")],
    )
    .unwrap();
    assert_eq!(
        plan.unnamed_reasons_of(&plan.slots[0]),
        [UnprovenNames::SelectionWithoutStandardProof.token()],
        "the retired unknown sibling keeps its reason"
    );
    assert!(
        plan.unnamed_reasons_of(&plan.slots[2]).is_empty(),
        "the named slot still reads no reason"
    );
}

#[test]
fn named_slot_carries_no_unnamed_reason() {
    // Positive twins: a manifest-authorized slot, and a slot where an
    // authorized name displaced `unknown`, carry no reason.
    let manifest = manifest_with(vec![resolved("C_Login", 0x10)]);
    let plan = build_from_test_sources(&[], std::slice::from_ref(&manifest));
    assert_eq!(plan.slots[0].names, ["C_Login"]);
    assert!(plan.unnamed_reasons_of(&plan.slots[0]).is_empty());

    let scanned = scanned_with(TEST_OBJECT, "/opt/p11.so", [0x10]);
    let manifest = manifest_with(vec![resolved("C_Login", 0x10)]);
    let plan = build_from_test_sources(
        std::slice::from_ref(&scanned),
        std::slice::from_ref(&manifest),
    );
    assert_eq!(plan.slots.len(), 1);
    assert_eq!(plan.slots[0].names, ["C_Login"]);
    assert!(plan.unnamed_reasons_of(&plan.slots[0]).is_empty());
}

#[test]
fn extend_carries_unnamed_reasons_and_drops_them_when_named() {
    // Live rebuilds extend: reasons survive the carry, while a slot
    // the surgery named drops them with `unknown`.
    let scanned = scanned_with(TEST_OBJECT, "/opt/p11.so", [0x10]);
    let mut plan = build_from_test_sources(std::slice::from_ref(&scanned), &[]);
    let rebuilt = build_from_test_sources(std::slice::from_ref(&scanned), &[]);
    plan.extend_exact(rebuilt).unwrap();
    assert_eq!(plan.slots.len(), 1);
    assert_eq!(plan.slots[0].names, [UNKNOWN_FUNCTION_NAME]);
    assert_eq!(
        plan.unnamed_reasons_of(&plan.slots[0]),
        [UnprovenNames::HeuristicTable.token()]
    );

    // Surgery twin: the old authorized name survives a rebuilt
    // unknown, so no reason may linger beside it.
    let manifest = manifest_with(vec![resolved("C_Login", 0x10)]);
    let mut named = build_from_test_sources(&[], std::slice::from_ref(&manifest));
    let rebuilt_unknown = build_from_test_sources(std::slice::from_ref(&scanned), &[]);
    named.extend_exact(rebuilt_unknown).unwrap();
    assert_eq!(named.slots.len(), 1);
    assert_eq!(named.slots[0].names, ["C_Login"]);
    assert!(
        named.unnamed_reasons_of(&named.slots[0]).is_empty(),
        "a slot the surgery named carries no reason"
    );
}

#[test]
fn selection_table_merges_reasons_with_a_retired_same_key_row() {
    // A retired unknown row and a fresh unknown selection slot can
    // share one AttachKey; the fresh claim must union its reason
    // with the retired row's, not replace it.
    let object = PinnedObjectId(7);
    let base = exact_plan(vec![], vec![exact_module(0, object)]);
    let mut plan = base.clone();
    let allocated = plan.clone();
    plan.add_selection_table(
        &allocated,
        ModuleId(0),
        [selection_target(object, 0x10, UNKNOWN_FUNCTION_NAME)],
    )
    .unwrap();
    let key = AttachKey::of(&plan.slots[0]);
    plan.deactivate(0);
    // A scan-discovered sibling proved the same target unproven
    // another way (extend surgery legitimately unions both tokens
    // onto one key; see mixed_unproven_sources_union_their_reasons).
    plan.slot_unnamed_reasons
        .get_mut(&key)
        .expect("the retired unknown row keeps its reason entry")
        .insert(UnprovenNames::HeuristicTable);
    let snapshot = plan.clone();
    plan.add_selection_table(
        &snapshot,
        ModuleId(0),
        [selection_target(object, 0x10, UNKNOWN_FUNCTION_NAME)],
    )
    .unwrap();
    assert_eq!(plan.slots.len(), 2);
    assert_eq!(plan.slots[1].names, [UNKNOWN_FUNCTION_NAME]);
    assert_eq!(
        plan.unnamed_reasons_of(&plan.slots[1]),
        [
            UnprovenNames::HeuristicTable.token(),
            UnprovenNames::SelectionWithoutStandardProof.token()
        ],
        "the fresh slot unions the retired row's reason with its own claim"
    );
}

fn unknown_pair_plan() -> (AttachPlan, AttachKey, AttachKey) {
    // Two unknown slots with distinct reason entries: the survivor
    // and the tail cell the give-backs remove.
    let object = PinnedObjectId(7);
    let mut plan = exact_plan(
        vec![
            exact_slot(0, object, 0x10, 0, vec![ModuleId(0)]),
            exact_slot(1, object, 0x20, 0, vec![ModuleId(0)]),
        ],
        vec![exact_module(0, object)],
    );
    for slot in &mut plan.slots {
        slot.names = vec![UNKNOWN_FUNCTION_NAME.into()];
    }
    let survivor = AttachKey::of(&plan.slots[0]);
    let tail = AttachKey::of(&plan.slots[1]);
    plan.slot_unnamed_reasons
        .insert(survivor, BTreeSet::from([UnprovenNames::HeuristicTable]));
    plan.slot_unnamed_reasons.insert(
        tail,
        BTreeSet::from([UnprovenNames::SelectionWithoutStandardProof]),
    );
    (plan, survivor, tail)
}

#[test]
fn withdraw_unlinked_additions_drops_reasons_for_given_back_cells() {
    // Never-linked tail cells are given back; their reason entries
    // must go with them, while a surviving unknown slot keeps its.
    let (mut plan, survivor, tail) = unknown_pair_plan();
    plan.deactivate(1);
    plan.withdraw_unlinked_additions(1);
    assert_eq!(plan.slots.len(), 1);
    assert!(
        !plan.slot_unnamed_reasons.contains_key(&tail),
        "the given-back cell's reason entry leaves with it"
    );
    assert_eq!(
        plan.unnamed_reasons_of(&plan.slots[0]),
        [UnprovenNames::HeuristicTable.token()],
        "the surviving unknown slot keeps its reason"
    );
    assert_eq!(AttachKey::of(&plan.slots[0]), survivor);
}

#[test]
fn excise_unlinked_tail_cells_drops_reasons_for_excised_cells() {
    // A withheld retry's never-linked tail cell is excised; its
    // reason entry must go with it, while a surviving unknown slot
    // keeps its.
    let (mut plan, survivor, tail) = unknown_pair_plan();
    plan.deactivate(1);
    let remap = plan.excise_unlinked_tail_cells(1, &BTreeSet::from([1u32]));
    assert_eq!(plan.slots.len(), 1);
    assert_eq!(remap, [0, u32::MAX]);
    assert!(
        !plan.slot_unnamed_reasons.contains_key(&tail),
        "the excised cell's reason entry leaves with it"
    );
    assert_eq!(
        plan.unnamed_reasons_of(&plan.slots[0]),
        [UnprovenNames::HeuristicTable.token()],
        "the surviving unknown slot keeps its reason"
    );
    assert_eq!(AttachKey::of(&plan.slots[0]), survivor);
}

#[test]
fn prune_capture_memory_drops_reasons_with_ordinals() {
    // The capture-memory bound covers reasons exactly like
    // ordinals: a cell the plan no longer holds takes its reason
    // entry with it, while a surviving unknown slot keeps both.
    let (mut plan, survivor, tail) = unknown_pair_plan();
    for (key, ordinal) in [(survivor, 7u16), (tail, 9u16)] {
        plan.slot_ordinals.insert(
            key,
            BTreeSet::from([SlotOrdinal {
                table_file_offset: None,
                ordinal,
            }]),
        );
    }
    // Stage the post-excise state: the tail cell is gone.
    plan.slots.pop();
    plan.prune_capture_memory();
    assert!(
        !plan.slot_ordinals.contains_key(&tail),
        "the excised cell's ordinals leave with it"
    );
    assert!(
        !plan.slot_unnamed_reasons.contains_key(&tail),
        "the excised cell's reason entry leaves with it"
    );
    assert_eq!(
        plan.slot_ordinals.get(&survivor).map(BTreeSet::len),
        Some(1),
        "the surviving unknown slot keeps its ordinals"
    );
    assert_eq!(
        plan.unnamed_reasons_of(&plan.slots[0]),
        [UnprovenNames::HeuristicTable.token()],
        "the surviving unknown slot keeps its reason"
    );
    assert_eq!(AttachKey::of(&plan.slots[0]), survivor);
}

#[test]
fn conservative_cursor_copies_unnamed_reasons() {
    // White-box drive of the cursor's carried-map stages plus
    // assembly: reasons travel like ordinals, whole.
    let scanned = scanned_with(TEST_OBJECT, "/opt/p11.so", [0x10]);
    let old = build_from_test_sources(std::slice::from_ref(&scanned), &[]);
    assert!(
        !old.slot_unnamed_reasons.is_empty(),
        "precondition: the old plan names a reason"
    );
    let mut cursor = ConservativePlanCursor::new();
    for _ in 0..1_000 {
        if cursor.phase == ConservativePlanPhase::Retire {
            break;
        }
        cursor.copy_one_map_entry(&old).unwrap();
    }
    assert_eq!(cursor.phase, ConservativePlanPhase::Retire);
    cursor.assemble(&old);
    let out = cursor.output.take().expect("assembly produces a plan");
    assert_eq!(out.slot_unnamed_reasons, old.slot_unnamed_reasons);
}

#[test]
fn conservative_rebuild_preserves_unnamed_reasons() {
    // End-to-end drive of `poll_conservative_rebuild` over a
    // nonempty reasons map: the measure/reserve/copy/assemble
    // stages carry the map whole, and the reservation covers it.
    use crate::discovery::identity::GraphStep;
    use crate::semantics_edge::resources::SemanticResourcePool;

    let drive = |old: &AttachPlan, surviving: &[ReconciledModule]| {
        let pins = PinnedObjects::empty();
        let mut stable = |object: PinnedObjectId| Some(ModuleId(object.0));
        let pool = SemanticResourcePool::default();
        let reserve = pool.reserver();
        let mut cursor = ConservativePlanCursor::new();
        let mut ready = false;
        for _ in 0..10_000 {
            let sources = ConservativePlanSources::new(surviving, &[], &pins, false);
            match old
                .poll_conservative_rebuild(sources, &mut stable, &mut cursor, &reserve, 256)
                .expect("conservative rebuild of a surviving module")
            {
                GraphStep::Ready => {
                    ready = true;
                    break;
                }
                GraphStep::Advanced | GraphStep::Yielded => {}
            }
        }
        assert!(ready, "the conservative rebuild reaches Ready");
        let rebuilt = cursor
            .plan()
            .expect("ready cursor holds the rebuilt plan")
            .clone();
        let required = cursor.required_bytes().expect("measure completed");
        (rebuilt, required)
    };

    let scanned = scanned_with(TEST_OBJECT, "/opt/p11.so", [0x10]);
    let old = build_from_test_sources(std::slice::from_ref(&scanned), &[]);
    assert_eq!(old.slots.len(), 1);
    assert_eq!(old.slots[0].names, [UNKNOWN_FUNCTION_NAME]);
    assert!(
        !old.slot_unnamed_reasons.is_empty(),
        "precondition: the old plan names a reason"
    );
    let surviving = [scanned];
    let (rebuilt, required) = drive(&old, &surviving);
    assert_eq!(rebuilt.slots.len(), old.slots.len());
    assert_eq!(
        rebuilt.slot_unnamed_reasons, old.slot_unnamed_reasons,
        "reasons survive the conservative rebuild"
    );
    for slot in &rebuilt.slots {
        assert!(
            !rebuilt.unnamed_reasons_of(slot).is_empty(),
            "the rebuilt unknown slot still reports its reason"
        );
    }
    // The twin differs only in the cleared map, so a larger
    // reservation proves the measure stage charges the map.
    let mut stripped = old.clone();
    stripped.slot_unnamed_reasons.clear();
    let (_, stripped_required) = drive(&stripped, &surviving);
    assert!(
        required > stripped_required,
        "the reservation covers the reasons map: {required} > {stripped_required}"
    );
}

#[test]
fn mixed_unproven_sources_union_their_reasons() {
    // A slot claimed by both an unlinked scan table and an unmatched
    // selection table carries both reasons, sorted.
    let scanned = scanned_with(TEST_OBJECT, "/opt/p11.so", [0x10]);
    let mut plan = build_from_test_sources(std::slice::from_ref(&scanned), &[]);
    assert_eq!(plan.slots[0].names, [UNKNOWN_FUNCTION_NAME]);
    let module = plan.modules[0].clone();
    let allocated = plan.clone();
    plan.add_selection_table(
        &allocated,
        module.id,
        [SelectionTableTarget::provider_local(
            module.object,
            "/opt/p11.so".into(),
            0x10,
            UNKNOWN_FUNCTION_NAME,
        )],
    )
    .unwrap();

    assert_eq!(plan.slots.len(), 1);
    assert_eq!(plan.slots[0].names, [UNKNOWN_FUNCTION_NAME]);
    assert_eq!(
        plan.unnamed_reasons_of(&plan.slots[0]),
        [
            UnprovenNames::HeuristicTable.token(),
            UnprovenNames::SelectionWithoutStandardProof.token(),
        ]
    );
}

fn prearm_piece(proved: Vec<(String, u64)>) -> PrearmPlanPiece {
    PrearmPlanPiece {
        object: TEST_PINNED_OBJECT,
        key: TEST_OBJECT,
        path: "/opt/p11.so".into(),
        proved,
        non_executable: Vec::new(),
    }
}

fn build_with_prearm(
    scanned: &[ReconciledModule],
    manifests: &[Manifest],
    prearm: &[PrearmPlanPiece],
) -> AttachPlan {
    build_from_sources_with(
        scanned,
        manifests,
        prearm,
        |key, _| u32::try_from(key.inode).ok().map(PinnedObjectId),
        |_, _| true,
        None,
        None,
        ExistingAllocation {
            slots: 0,
            active: &BTreeMap::new(),
            revivable: &BTreeMap::new(),
            retired_keys: &BTreeMap::new(),
            retired_slots: &BTreeSet::new(),
            prior_slots: &[],
            prior_identities: &BTreeMap::new(),
            owned: &BTreeMap::new(),
            first_plan: None,
            first_plan_had_provider: false,
        },
        false,
        AdmissionPolicy::detailed(),
        AdmissionScope::Named,
        false,
    )
}

#[test]
fn bare_prearm_stays_count_only_without_manifest_authority() {
    // File selection is not attestation: export-proved targets stay
    // named but count-only until an accepted manifest supplies authority.
    let plan = build_with_prearm(&[], &[], &[prearm_piece(vec![("C_SignInit".into(), 0x10)])]);
    assert_eq!(plan.slots.len(), 1);
    assert_eq!(plan.slots[0].names, ["C_SignInit"]);
    assert_eq!(plan.slots[0].descriptor_index, 0);
    assert_eq!(plan.slots[0].semantics, SlotSemantics::COUNT_ONLY);
    assert!(!plan.slots[0].semantic_authorized);
}

#[test]
fn manifest_backed_prearm_keeps_semantic_authority() {
    // Positive twin: the same export plus an accepted manifest claim
    // for the same object authorizes the descriptor.
    let manifest = manifest_with(vec![resolved("C_SignInit", 0x10)]);
    let plan = build_with_prearm(
        &[],
        std::slice::from_ref(&manifest),
        &[prearm_piece(vec![("C_SignInit".into(), 0x10)])],
    );
    assert_eq!(plan.slots.len(), 1);
    assert!(plan.slots[0].semantic_authorized);
    assert_ne!(plan.slots[0].descriptor_index, 0);
    assert_eq!(
        plan.slots[0].semantics,
        crate::kinds::descriptor("C_SignInit").unwrap()
    );
}

fn inventory_budget_for_prearm_test(endpoints: u64) -> crate::capacity::InventoryBudget {
    crate::capacity::InventoryBudget::new(endpoints, endpoints * 8).unwrap()
}

#[test]
fn inventory_policy_with_prearm_plans_proved_offsets_count_only() {
    // Proved pre-arm offsets lower into an Inventory-policy plan like
    // manifest-side operator input: count-only without
    // independent manifest authority, carrying the Inventory admission
    // policy the inventory attach set requires.
    let budget = inventory_budget_for_prearm_test(4096);
    let plan = build_from_sources_for_policy_scoped_with_prearm(
        &[],
        &[],
        &[prearm_piece(vec![("C_SignInit".into(), 0x10)])],
        &PinnedObjects::empty(),
        AdmissionPolicy::Inventory(budget),
        AdmissionScope::Shared,
    );
    assert_eq!(plan.admission_policy(), AdmissionPolicy::Inventory(budget));
    assert_eq!(plan.refused_modules().count(), 0);
    assert_eq!(plan.slots.len(), 1);
    assert_eq!(plan.slots[0].names, ["C_SignInit"]);
    assert_eq!(plan.slots[0].file_offset, 0x10);
    assert_eq!(plan.slots[0].descriptor_index, 0);
    assert_eq!(plan.slots[0].semantics, SlotSemantics::COUNT_ONLY);
    assert!(!plan.slots[0].semantic_authorized);
    assert!(plan.is_active(plan.slots[0].index));
    plan.validate_slot_index().unwrap();
}

#[test]
fn inventory_policy_with_empty_prearm_builds_the_old_plan() {
    // Additive-only: an empty pre-arm slice builds exactly the plan the
    // old entry builds — every non-pre-arm capture is untouched.
    let scanned = scanned_with(TEST_OBJECT, "/opt/p11.so", [0x10]);
    let manifest = manifest_with(vec![resolved("C_Sign", 0x10)]);
    let policy = AdmissionPolicy::Inventory(inventory_budget_for_prearm_test(4096));
    let old = build_from_sources_for_policy_scoped(
        std::slice::from_ref(&scanned),
        std::slice::from_ref(&manifest),
        &PinnedObjects::empty(),
        policy,
        AdmissionScope::Shared,
    );
    let new = build_from_sources_for_policy_scoped_with_prearm(
        std::slice::from_ref(&scanned),
        std::slice::from_ref(&manifest),
        &[],
        &PinnedObjects::empty(),
        policy,
        AdmissionScope::Shared,
    );
    assert_eq!(old, new);
}

#[test]
fn inventory_policy_prearm_beyond_budget_is_refused_not_admitted() {
    // No admission-cap change: proved offsets compete within the
    // Inventory budget; past it the module is refused whole, never
    // silently admitted beyond the cap.
    let budget = inventory_budget_for_prearm_test(4096);
    let proved: Vec<(String, u64)> = (0..5000u64)
        .map(|index| (format!("C_Extra{index:04}"), 0x10 + index * 8))
        .collect();
    let plan = build_from_sources_for_policy_scoped_with_prearm(
        &[],
        &[],
        &[prearm_piece(proved)],
        &PinnedObjects::empty(),
        AdmissionPolicy::Inventory(budget),
        AdmissionScope::Shared,
    );
    assert_eq!(plan.refused_modules().count(), 1);
    assert!(plan.slots.is_empty());
}

#[test]
fn raw_key_cannot_authorize_a_distinct_pinned_object() {
    let mut scanned = scanned_with(TEST_OBJECT, "/opt/p11.so", [0x10]);
    let scanned_object = PinnedObjectId(200);
    scanned.object = scanned_object;
    scanned.entry_objects[0][0] = scanned_object;
    let manifest = manifest_with(vec![resolved("C_Sign", 0x10)]);
    let manifest_object = PinnedObjectId(100);

    let plan = build_from_sources_with(
        std::slice::from_ref(&scanned),
        std::slice::from_ref(&manifest),
        &[],
        |_, _| Some(manifest_object),
        |_, _| true,
        None,
        None,
        ExistingAllocation {
            slots: 0,
            active: &BTreeMap::new(),
            revivable: &BTreeMap::new(),
            retired_keys: &BTreeMap::new(),
            retired_slots: &BTreeSet::new(),
            prior_slots: &[],
            prior_identities: &BTreeMap::new(),
            owned: &BTreeMap::new(),
            first_plan: None,
            first_plan_had_provider: false,
        },
        false,
        AdmissionPolicy::detailed(),
        AdmissionScope::Named,
        false,
    );

    assert_eq!(plan.slots.len(), 2, "distinct pinned objects stay distinct");
    let scan_slot = plan
        .slots
        .iter()
        .find(|slot| slot.object == scanned_object)
        .unwrap();
    assert_eq!(scan_slot.semantics, SlotSemantics::COUNT_ONLY);
    assert!(!scan_slot.semantic_authorized);
    // Task 1.3: the unlinked scan slot is unnamed, and an unnamed slot
    // cannot resolve one descriptor.
    assert_eq!(scan_slot.names, ["unknown"]);
    assert!(scan_slot.semantic_ambiguous);
    let manifest_slot = plan
        .slots
        .iter()
        .find(|slot| slot.object == manifest_object)
        .unwrap();
    assert_eq!(
        manifest_slot.semantics,
        crate::kinds::descriptor("C_Sign").unwrap()
    );
    assert!(manifest_slot.semantic_authorized);
}

#[test]
fn manifest_target_with_a_different_provider_abi_is_skipped() {
    let manifest = manifest_with(vec![resolved("C_Sign", 0x10)]);
    let plan = build_from_sources_with(
        &[],
        std::slice::from_ref(&manifest),
        &[],
        |_, _| Some(PinnedObjectId(1)),
        |_, _| false,
        None,
        None,
        ExistingAllocation {
            slots: 0,
            active: &BTreeMap::new(),
            revivable: &BTreeMap::new(),
            retired_keys: &BTreeMap::new(),
            retired_slots: &BTreeSet::new(),
            prior_slots: &[],
            prior_identities: &BTreeMap::new(),
            owned: &BTreeMap::new(),
            first_plan: None,
            first_plan_had_provider: false,
        },
        false,
        AdmissionPolicy::detailed(),
        AdmissionScope::Named,
        false,
    );
    assert!(plan.slots.is_empty());
    assert_eq!(plan.entries_seen, 1);
    assert!(plan.skipped[0].reason.contains("different target ABI"));
}

#[test]
fn unresolvable_entries_become_skipped_evidence() {
    let m = manifest_with(vec![
        resolved("C_Sign", 0x10),
        rec("C_GetFunctionStatus", Resolution::NullPointer),
        rec("C_Weird", Resolution::NonFileBacked),
        rec("C_Gone", Resolution::Unmapped),
    ]);
    let p = build(&m);
    assert_eq!(p.slots.len(), 1);
    assert_eq!(p.skipped.len(), 3);
    assert_eq!(p.entries_seen, 4);
    let reasons: Vec<&str> = p.skipped.iter().map(|s| s.reason.as_str()).collect();
    assert!(reasons.contains(&"null pointer"));
    assert!(reasons.contains(&"non-file-backed"));
    assert!(reasons.contains(&"unmapped"));
}

#[test]
fn an_object_with_no_provenance_identity_is_skipped_not_attached() {
    let mut m = manifest_with(vec![resolved("C_Sign", 0x10)]);
    m.provenance_objects[0].path = "/opt/other.so".into();
    m.provenance_objects[0].identity.sha256 = Some("22".repeat(32));
    let p = build(&m);
    assert!(p.slots.is_empty());
    assert_eq!(p.skipped.len(), 1);
    assert!(
        p.skipped[0].reason.contains("no provenance record"),
        "{:?}",
        p.skipped[0]
    );
}

#[test]
fn surface_summaries_are_populated_from_the_manifest() {
    let m = manifest_with(vec![resolved("C_Initialize", 0x10)]);
    let p = build(&m);
    assert_eq!(p.surfaces.len(), 1);
    assert_eq!(p.surfaces[0].source, "legacy_function_list");
    assert_eq!(
        p.surfaces[0].walk,
        "known_prefix; version metadata unavailable"
    );
    assert_eq!(p.surfaces[0].acquisition, "ok");
    assert_eq!(p.surfaces[0].functions, 1);
    assert_eq!(p.vendor_interfaces, 0);
    assert_eq!(p.interface_list, "absent");
}

/// An interface name is provider-supplied bytes. `inspect` shows them; a
/// capture document must not carry them, however they got into the manifest.
#[test]
fn an_interface_surface_is_labelled_by_classification_never_by_provider_bytes() {
    let mut m = manifest_with(vec![resolved("C_Sign", 0x10)]);
    m.surfaces[0].source = SurfaceSource::Interface {
        index: 0,
        raw_name_hex: Some("504b4353203131".into()),
        name_lossy: Some("PKCS 11".into()),
        name_error: None,
        flags: 1,
        classification: InterfaceClassification::ExactStandard,
    };
    let p = build(&m);
    assert_eq!(p.surfaces[0].source, "interface[0] exact_standard");

    m.surfaces[0].source = SurfaceSource::Interface {
        index: 3,
        raw_name_hex: None,
        name_lossy: None,
        name_error: Some("null name pointer".into()),
        flags: 0,
        classification: InterfaceClassification::CorroboratedStandardPrefix,
    };
    m.surfaces[0].walk = WalkOutcome::KnownPrefix;
    let p = build(&m);
    assert_eq!(
        p.surfaces[0].source, "interface[3] corroborated_standard_prefix",
        "an unnamed interface is classified, never labelled with its error text"
    );
}

#[test]
fn surface_summaries_carry_gap_provenance() {
    let mut m = manifest_with(vec![resolved("C_Sign", 0x10)]);
    m.interface_list = Acquisition::Error {
        detail: "boom".into(),
    };
    m.surfaces[0].walk = WalkOutcome::KnownPrefix;
    m.surfaces[0].acquisition = Acquisition::Error {
        detail: "partial read".into(),
    };
    m.vendor_interfaces = vec![VendorInterface {
        index: 1,
        raw_name_hex: None,
        name_lossy: None,
        name_error: Some("null name pointer".into()),
        version: None,
        version_error: Some("null function-list pointer".into()),
        flags: 0,
        func_list_null: true,
    }];
    let p = build(&m);
    assert_eq!(
        p.surfaces[0].walk,
        "known_prefix; version metadata unavailable"
    );
    assert_eq!(p.surfaces[0].acquisition, "error: partial read");
    assert_eq!(p.vendor_interfaces, 1);
    assert_eq!(p.interface_list, "error: boom");
}

#[test]
fn known_matrix_fits_and_overflow_is_refused_whole() {
    let make = |count| {
        let mut plan = AttachPlan::from_slots(
            (0..count)
                .map(|index| Slot {
                    index: index as u32,
                    descriptor_index: 0,
                    object: PinnedObjectId(42),
                    object_path: "/opt/p11.so".into(),
                    file_offset: index as u64 * 8,
                    names: vec!["C_Initialize".into()],
                    aliased: false,
                    semantics: SlotSemantics::COUNT_ONLY,
                    semantic_authorized: true,
                    semantic_ambiguous: false,
                    fork_safe: false,
                    module_ids: vec![ModuleId(0)],
                })
                .collect(),
        );
        plan.entries_seen = count;
        plan
    };
    assert!(ensure_capacity(&make(424)).is_ok());
    let error = ensure_capacity(&make(MAX_SLOTS as usize + 1)).unwrap_err();
    assert!(error.contains(&format!("requires {}", MAX_SLOTS + 1)));
    assert!(error.contains(&format!("only {MAX_SLOTS}")));
    assert!(error.contains("refusing to attach a prefix"));
}

/// Mutation caught: allowing a scan-only or ambiguous target to retain a
/// canonical descriptor would make semantic capture depend on discovery.
#[test]
fn slot_descriptor_indices_follow_manifest_authority() {
    let mut scan = scanned_with(TEST_OBJECT, "/opt/p11.so", [0x10]);
    scan.scanned.tables[0].entries[0].name = "C_SignInit";
    let scan = build_from_test_sources(&[scan], &[]);
    assert_eq!(scan.slots[0].descriptor_index, 0);

    let manifest = build(&manifest_with(vec![resolved("C_SignInit", 0x10)]));
    assert_eq!(
        manifest.slots[0].descriptor_index,
        crate::kinds::function_id("C_SignInit").unwrap() + 1
    );

    let aliases = build(&manifest_with(vec![
        resolved("C_InitPIN", 0x10),
        resolved("C_SetPIN", 0x10),
    ]));
    assert_eq!(
        aliases.slots[0].descriptor_index,
        crate::kinds::function_id("C_InitPIN").unwrap() + 1
    );

    let conflict = build(&manifest_with(vec![
        resolved("C_SignInit", 0x10),
        resolved("C_VerifyInit", 0x10),
    ]));
    assert_eq!(conflict.slots[0].descriptor_index, 0);
}

#[test]
fn a_manifest_over_the_ceiling_is_refused_whole_and_names_the_module() {
    let m = manifest_with(
        (0..(MAX_SLOTS as u64 + 1))
            .map(|i| resolved("C_Sign", i * 8))
            .collect(),
    );
    let p = build(&m);
    assert!(p.slots.is_empty(), "a prefix is never attached");
    assert!(p.modules.is_empty());
    assert_eq!(
        p.entries_seen,
        MAX_SLOTS as usize + 1,
        "decoded occurrences survive refusal"
    );
    assert_eq!(p.modules_skipped.len(), 1);
    assert_eq!(p.modules_skipped[0].subject, "/opt/p11.so");
    assert!(
        p.modules_skipped[0]
            .reason
            .contains(&format!("{}", MAX_SLOTS + 1))
            && p.modules_skipped[0]
                .reason
                .contains(&format!("{MAX_SLOTS}")),
        "{:?}",
        p.modules_skipped[0]
    );
}

/// A manifest and the scan describing the *same object* are one module with one
/// slot space, not two rivals: treating them as two would mark every corroborated
/// target COUNT_ONLY and force PARTIAL, turning `--manifest` into a trapdoor.
#[test]
fn a_manifest_and_a_scan_of_the_same_object_are_one_module() {
    use crate::discovery::scan::ScannedInterface;

    let mut m = manifest_with(vec![resolved("C_Sign", 0x10), resolved("C_Login", 0x50)]);
    // Both sources describe the same one standard interface of the same
    // provider — the shape that made the old sum report two.
    m.surfaces[0].source = SurfaceSource::Interface {
        index: 0,
        raw_name_hex: Some("504b4353203131".into()),
        name_lossy: Some("PKCS 11".into()),
        name_error: None,
        flags: 1,
        classification: InterfaceClassification::ExactStandard,
    };
    let mut scanned = scanned_with(TEST_OBJECT, "/opt/p11.so", [0x10, 0x60]);
    scanned.scanned.tables[0].entries[1].name = "C_Verify";
    scanned.scanned.interfaces = vec![ScannedInterface {
        index: 0,
        name_class: "exact_standard",
        name_lossy: Some("PKCS 11".into()),
        name_private: Some(b"PKCS 11".to_vec()),
        flags: 1,
        table: Some(0),
    }];

    let p = build_from_test_sources(std::slice::from_ref(&scanned), std::slice::from_ref(&m));
    assert_eq!(p.modules.len(), 1, "{:?}", p.modules);
    assert_eq!(p.modules[0].source, "scan+manifest");
    assert_eq!(p.module_ambiguous, 0, "corroboration is not ambiguity");
    // The union: 0x10 from both, 0x60 only the scan saw, 0x50 only the manifest.
    let offsets: Vec<u64> = p.slots.iter().map(|s| s.file_offset).collect();
    assert_eq!(offsets, vec![0x10, 0x60, 0x50]);
    for slot in &p.slots {
        assert_eq!(slot.module_ids, vec![ModuleId(0)], "{slot:?}");
        assert!(!slot.semantic_ambiguous, "{slot:?}");
    }
    // Both sources' tables stay visible as evidence — they declare their own
    // source, so two entries for one table is honest. `interfaces` is a flat
    // count with nowhere to say that, so it must never double.
    assert_eq!(p.modules[0].tables.len(), 2);
    assert_eq!(
        p.modules[0].interfaces, 1,
        "one provider, one interface, described twice"
    );
}

#[test]
fn an_oversized_scan_cannot_be_reattached_through_a_manifest_subset() {
    let later = ObjectKey {
        device: Device { major: 8, minor: 1 },
        inode: 99,
    };
    let scanned = [
        scanned_with(
            TEST_OBJECT,
            "/opt/p11.so",
            (0..MAX_SLOTS + 1).map(|i| u64::from(i) * 8),
        ),
        scanned_with(later, "/opt/later.so", [0x9000, 0x9010]),
    ];
    let manifest = manifest_with(vec![resolved("C_Sign", 0)]);

    let p = build_from_test_sources(&scanned, std::slice::from_ref(&manifest));
    assert_eq!(p.slots.len(), 2, "only the later distinct module fits");
    assert!(
        p.slots
            .iter()
            .all(|slot| slot.object == PinnedObjectId(later.inode as u32))
    );
    assert_eq!(p.modules.len(), 1);
    assert_eq!(p.modules[0].path, "/opt/later.so");
    assert_eq!(p.modules[0].source, "scan");
    assert_eq!(p.modules_skipped.len(), 1);
    assert_eq!(p.modules_skipped[0].subject, "/opt/p11.so");
    assert!(
        p.modules_skipped[0]
            .reason
            .contains(&format!("module needs {} more", MAX_SLOTS + 1))
    );
    assert!(p.modules_skipped[0].reason.contains("0 are in use"));
}

#[test]
fn an_overflowing_scan_manifest_union_refuses_the_whole_module() {
    let later = ObjectKey {
        device: Device { major: 8, minor: 1 },
        inode: 99,
    };
    let scanned = [
        scanned_with(TEST_OBJECT, "/opt/p11.so", [0, 8]),
        scanned_with(later, "/opt/later.so", [0x9000, 0x9010]),
    ];
    let manifest = manifest_with(
        (0..u64::from(MAX_SLOTS + 1))
            .map(|i| resolved("C_Sign", i * 8))
            .collect(),
    );

    let p = build_from_test_sources(&scanned, std::slice::from_ref(&manifest));
    assert_eq!(
        p.slots.len(),
        2,
        "no scan prefix of the refused module remains"
    );
    assert!(
        p.slots
            .iter()
            .all(|slot| slot.object == PinnedObjectId(later.inode as u32))
    );
    assert_eq!(p.modules.len(), 1);
    assert_eq!(p.modules[0].path, "/opt/later.so");
    assert_eq!(
        p.modules[0].tables.len(),
        1,
        "later-module evidence stays complete"
    );
    assert_eq!(p.modules_skipped.len(), 1);
    assert_eq!(p.modules_skipped[0].subject, "/opt/p11.so");
    assert!(
        p.modules_skipped[0]
            .reason
            .contains(&format!("module needs {} more", MAX_SLOTS + 1))
    );
    assert!(p.modules_skipped[0].reason.contains("0 are in use"));
}

#[test]
fn module_of_slot_names_one_module_or_nobody() {
    let m = manifest_with(vec![resolved("C_Sign", 0x10)]);
    let p = build(&m);
    assert_eq!(p.module_of_slot(0), Some(ModuleId(0)));
    assert_eq!(p.module_of_slot(7), None, "unknown slot");
}

fn exact_module(id: u32, object: PinnedObjectId) -> ModuleSummary {
    ModuleSummary {
        id: ModuleId(id),
        object,
        key: ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: u64::from(object.0),
        },
        path: format!("/opt/module{}.so", object.0),
        tables: vec![],
        interfaces: 0,
        source: "manifest",
        corroborated: false,
        skipped: vec![],
        admission_class: None,
    }
}

fn exact_slot(
    index: u32,
    object: PinnedObjectId,
    file_offset: u64,
    descriptor_index: u32,
    module_ids: Vec<ModuleId>,
) -> Slot {
    Slot {
        index,
        descriptor_index,
        object,
        object_path: format!("/proc/self/fd/{}", object.0),
        file_offset,
        names: vec!["C_Sign".into()],
        aliased: false,
        semantics: crate::kinds::DESCRIPTORS[descriptor_index as usize],
        semantic_authorized: descriptor_index != 0,
        semantic_ambiguous: descriptor_index == 0,
        fork_safe: false,
        module_ids,
    }
}

fn exact_plan(slots: Vec<Slot>, modules: Vec<ModuleSummary>) -> AttachPlan {
    let mut plan = AttachPlan::from_slots(slots);
    plan.modules = modules;
    plan.entries_seen = plan.slots.len();
    plan
}

#[cfg(feature = "wide-detailed-2112")]
#[test]
fn wide_detailed_admits_all_2112_exact_targets_and_refuses_2113_whole() {
    let object = PinnedObjectId(7);
    let slots: Vec<_> = (0..2_113)
        .map(|index| exact_slot(index, object, u64::from(index) * 8, 0, vec![]))
        .collect();
    let admitted =
        AttachPlan::from_slots_with_policy(slots[..2_112].to_vec(), AdmissionPolicy::detailed())
            .expect("all 2,112 distinct physical offsets must fit the wide profile");
    assert_eq!(admitted.slots.len(), 2_112);
    assert_eq!(admitted.slots[2_111].index, 2_111);
    let error = AttachPlan::from_slots_with_policy(slots, AdmissionPolicy::detailed())
        .expect_err("2,113 endpoints must be refused before any attachment");
    assert!(error.contains("2113") && error.contains("2112"), "{error}");
}

#[test]
fn sized_detailed_policy_caps_admission_at_the_host_budget() {
    // A 256-CPU, 2 GiB host sizes the Detailed ceiling to 662 (wide;
    // the 512 build clamps the same request to its own ceiling): the
    // last admitted endpoint fits and the next is refused naming it.
    let sized = 662.min(MAX_SLOTS);
    let policy = AdmissionPolicy::detailed_sized(662);
    let object = PinnedObjectId(11);
    let slots: Vec<_> = (0..sized + 1)
        .map(|index| exact_slot(index, object, u64::from(index) * 8, 0, vec![]))
        .collect();
    let admitted = AttachPlan::from_slots_with_policy(slots[..sized as usize].to_vec(), policy)
        .expect("the sized ceiling must admit exactly its endpoints");
    assert_eq!(admitted.slots.len(), sized as usize);
    let error = AttachPlan::from_slots_with_policy(slots, policy)
        .expect_err("one past the sized ceiling must be refused");
    assert!(
        error.contains(&(sized + 1).to_string()) && error.contains(&format!("{sized}")),
        "{error}"
    );
    // The default stays the compiled ceiling.
    assert_eq!(
        AdmissionPolicy::detailed(),
        AdmissionPolicy::Detailed(crate::capacity::DetailedBudget::compiled())
    );
}

fn provisional_plan(object: PinnedObjectId) -> AttachPlan {
    exact_plan(vec![], vec![exact_module(0, object)])
}

#[test]
fn interface_only_helper_inventory_reaches_count_only_selection_plan() {
    let dir = tempfile::tempdir().unwrap();
    let fixtures =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("crates/discover/tests/fixture");
    let helper = dir.path().join("helper.so");
    let provider = dir.path().join("provider.so");
    assert!(
        std::process::Command::new("gcc")
            .args(["-shared", "-fPIC", "-Wl,-soname,helper.so", "-o"])
            .arg(&helper)
            .arg(fixtures.join("helper.c"))
            .status()
            .unwrap()
            .success()
    );
    assert!(
        std::process::Command::new("gcc")
            .args(["-shared", "-fPIC", "-DINTERFACE_ONLY_FIXTURE=1", "-o"])
            .arg(&provider)
            .arg(fixtures.join("provider.c"))
            .arg(&helper)
            .arg(format!("-Wl,-rpath,{}", dir.path().display()))
            .status()
            .unwrap()
            .success()
    );
    let manifest = selection_recovery_tests::acquire_manifest(&provider);
    assert_eq!(manifest.interface_list, Acquisition::Absent);
    assert_eq!(manifest.surfaces[0].acquisition, Acquisition::Absent);
    assert!(crate::manifest_input::validate_structure(&manifest).is_empty());
    let pins = crate::discovery::identity::pin_manifest_objects(&manifest).unwrap();
    let mut plan = build_from_sources(&[], std::slice::from_ref(&manifest), &pins);
    assert!(plan.slots.is_empty());
    assert_eq!(plan.modules.len(), 1);
    let allocated = plan.clone();
    for (_, targets) in crate::discovery::engine::manifest_selection_targets(&manifest, &pins) {
        plan.add_selection_table(&allocated, ModuleId(0), targets)
            .unwrap();
    }
    assert_eq!(plan.slots.len(), 92);
    assert!(plan.slots.iter().all(|slot| slot.descriptor_index == 0
        && !slot.semantic_authorized
        && slot.semantics == SlotSemantics::COUNT_ONLY));
    assert!(
        plan.slots
            .iter()
            .any(|slot| slot.names == ["C_MessageVerifyFinal"])
    );
}

fn selection_target(
    object: PinnedObjectId,
    file_offset: u64,
    name: &'static str,
) -> SelectionTableTarget {
    SelectionTableTarget::provider_local(
        object,
        format!("/proc/self/fd/{}", object.0),
        file_offset,
        name,
    )
}

#[test]
fn selection_table_reuses_inventory_key_without_descriptor_downgrade() {
    let object = PinnedObjectId(7);
    let inventory = exact_slot(0, object, 0x10, 1, vec![ModuleId(0)]);
    let allocated = exact_plan(vec![inventory.clone()], vec![exact_module(0, object)]);
    let mut rebuilt = allocated.clone();

    rebuilt
        .add_selection_table(
            &allocated,
            ModuleId(0),
            [selection_target(object, 0x10, "C_Verify")],
        )
        .unwrap();

    assert_eq!(rebuilt.slots.len(), 1);
    let reused = &rebuilt.slots[0];
    assert_eq!(reused.descriptor_index, inventory.descriptor_index);
    assert_eq!(reused.semantics, inventory.semantics);
    assert_eq!(reused.semantic_authorized, inventory.semantic_authorized);
    assert_eq!(reused.semantic_ambiguous, inventory.semantic_ambiguous);
    assert_eq!(reused.fork_safe, inventory.fork_safe);
    assert_eq!(reused.module_ids, inventory.module_ids);
    assert_eq!(reused.names, ["C_Sign", "C_Verify"]);
    assert!(reused.aliased);
    let mut expected = allocated.clone();
    expected.slots[0].names.push("C_Verify".into());
    expected.slots[0].aliased = true;
    // The selected position is disclosed too (review answer (c)); a
    // selection table has no table location.
    expected.slot_ordinals.insert(
        AttachKey::of(&expected.slots[0]),
        BTreeSet::from([SlotOrdinal {
            table_file_offset: None,
            ordinal: standard_ordinal("C_Verify").unwrap(),
        }]),
    );
    assert_eq!(rebuilt, expected, "only finite alias metadata may change");
    assert_eq!(rebuilt.module_of_slot(0), Some(ModuleId(0)));
}

#[test]
fn selection_table_coalesces_physical_keys_and_extends_with_ordinary_delta() {
    let object = PinnedObjectId(7);
    let allocated = exact_plan(vec![], vec![exact_module(0, object)]);
    let mut rebuilt = allocated.clone();

    rebuilt
        .add_selection_table(
            &allocated,
            ModuleId(0),
            [
                selection_target(object, 0x10, "C_Sign"),
                selection_target(object, 0x10, "C_Verify"),
                selection_target(object, 0x20, "C_Encrypt"),
            ],
        )
        .unwrap();

    assert_eq!(rebuilt.slots.len(), 2);
    assert_eq!(rebuilt.slots[0].names, ["C_Sign", "C_Verify"]);
    assert!(rebuilt.slots[0].aliased);
    assert_eq!(rebuilt.slots[1].names, ["C_Encrypt"]);
    for slot in &rebuilt.slots {
        assert_eq!(slot.descriptor_index, 0);
        assert_eq!(slot.semantics, SlotSemantics::COUNT_ONLY);
        assert!(!slot.semantic_authorized);
        assert!(!slot.semantic_ambiguous);
        assert!(!slot.fork_safe);
        assert_eq!(slot.module_ids, [ModuleId(0)]);
    }

    let mut committed = allocated;
    let delta = committed.extend_exact(rebuilt).unwrap();
    assert_eq!(
        delta.new.iter().map(|slot| slot.index).collect::<Vec<_>>(),
        [0, 1]
    );
    assert!(delta.replace.is_empty());
    assert!(delta.retire.is_empty());
}

#[test]
fn selection_table_capacity_refusal_mutates_nothing() {
    let object = PinnedObjectId(7);
    let slots = (0..MAX_SLOTS)
        .map(|index| exact_slot(index, object, u64::from(index) * 8, 0, vec![ModuleId(0)]))
        .collect();
    let allocated = exact_plan(slots, vec![exact_module(0, object)]);
    let mut rebuilt = exact_plan(vec![], vec![exact_module(0, object)]);
    let before = rebuilt.clone();

    assert!(
        rebuilt
            .add_selection_table(
                &allocated,
                ModuleId(0),
                [
                    selection_target(object, 0x10000, "C_Sign"),
                    selection_target(object, 0x10008, "C_Verify"),
                ],
            )
            .is_err()
    );
    assert_eq!(rebuilt, before, "a refused table cannot leave a prefix");
}

#[test]
fn selection_table_capacity_counts_pending_overlap_and_retired_allocations() {
    let object = PinnedObjectId(7);
    let allocated_slots = (0..MAX_SLOTS - 2)
        .map(|index| exact_slot(index, object, u64::from(index) * 8, 0, vec![ModuleId(0)]))
        .collect();
    let allocated = exact_plan(allocated_slots, vec![exact_module(0, object)]);
    let pending = exact_slot(0, object, 0x10000, 1, vec![ModuleId(0)]);
    let mut fits = exact_plan(vec![pending.clone()], vec![exact_module(0, object)]);
    fits.add_selection_table(
        &allocated,
        ModuleId(0),
        [
            selection_target(object, pending.file_offset, "C_Verify"),
            selection_target(object, 0x10008, "C_Encrypt"),
        ],
    )
    .unwrap();
    assert_eq!(
        fits.slots.len(),
        2,
        "the overlapping target is not charged twice"
    );
    let mut committed = allocated.clone();
    assert_eq!(committed.extend_exact(fits).unwrap().new.len(), 2);
    assert_eq!(committed.slots.len(), MAX_SLOTS as usize);

    let mut overflows = exact_plan(vec![pending], vec![exact_module(0, object)]);
    let before = overflows.clone();
    assert!(
        overflows
            .add_selection_table(
                &allocated,
                ModuleId(0),
                [
                    selection_target(object, 0x10000, "C_Verify"),
                    selection_target(object, 0x10008, "C_Encrypt"),
                    selection_target(object, 0x10010, "C_Decrypt"),
                ],
            )
            .is_err()
    );
    assert_eq!(
        overflows, before,
        "pending over-budget work leaves no prefix"
    );

    let retired_key = 0x20000;
    let mut retired = exact_plan(
        vec![exact_slot(0, object, retired_key, 0, vec![ModuleId(0)])],
        vec![exact_module(0, object)],
    );
    retired.deactivate(0);
    let mut rebuilt = exact_plan(vec![], vec![exact_module(0, object)]);
    rebuilt
        .add_selection_table(
            &retired,
            ModuleId(0),
            [selection_target(object, retired_key, "C_Sign")],
        )
        .unwrap();
    let delta = retired.extend_exact(rebuilt).unwrap();
    assert_eq!(delta.new[0].index, 1, "a retired key gets a fresh slot");
}

#[test]
fn selection_table_rejects_missing_or_wrong_provider_without_mutation() {
    let object = PinnedObjectId(7);
    let allocated = exact_plan(vec![], vec![exact_module(0, object)]);
    let mut rebuilt = allocated.clone();
    let before = rebuilt.clone();

    assert!(
        rebuilt
            .add_selection_table(
                &allocated,
                ModuleId(9),
                [selection_target(object, 0x10, "C_Sign")],
            )
            .is_err()
    );
    assert_eq!(rebuilt, before);
    assert!(
        rebuilt
            .add_selection_table(
                &allocated,
                ModuleId(0),
                [selection_target(PinnedObjectId(8), 0x10, "C_Sign")],
            )
            .is_err()
    );
    assert_eq!(rebuilt, before);
}

#[test]
fn provisional_get_function_list_seed_is_count_only_without_table_evidence() {
    let object = PinnedObjectId(7);
    let mut plan = provisional_plan(object);

    let inserted = plan
        .add_provisional_get_function_list(ProvisionalGetFunctionList {
            module: ModuleId(0),
            object,
            object_path: "/opt/p11.so".into(),
            file_offset: 0x10,
        })
        .unwrap()
        .unwrap();

    assert_eq!(inserted.index, 0);
    assert_eq!(inserted.descriptor_index, 0);
    assert_eq!(inserted.names, ["C_GetFunctionList"]);
    assert!(!inserted.semantic_authorized);
    assert!(!inserted.semantic_ambiguous);
    assert!(!inserted.aliased);
    assert!(!inserted.fork_safe);
    assert_eq!(inserted.module_ids, [ModuleId(0)]);
    assert!(plan.modules[0].tables.is_empty());
    assert!(plan.surfaces.is_empty());
    assert_eq!(plan.entries_seen, 0);
    assert_eq!(plan.provisional_get_function_list.len(), 1);
}

/// A provider attached only through its count-only seed still owes its
/// table: the owned-pause chain must stay armed through that window.
/// Once any table slot names the object, the surviving seed is the
/// export's own endpoint row, not pending publication (NSS softokn:
/// `C_GetFunctionList` is a dispatch trampoline outside every table,
/// so its seed key never gains a table slot).
#[test]
fn seed_alone_leaves_its_object_attached_only_through_seeds() {
    let object = PinnedObjectId(7);
    let mut plan = provisional_plan(object);
    plan.add_provisional_get_function_list(ProvisionalGetFunctionList {
        module: ModuleId(0),
        object,
        object_path: "/opt/p11.so".into(),
        file_offset: 0x10,
    })
    .unwrap();
    assert!(plan.object_attached_only_through_seeds(object));
    assert!(!plan.object_attached_only_through_seeds(PinnedObjectId(8)));
}

#[test]
fn published_table_slot_clears_the_seed_only_attachment() {
    let object = PinnedObjectId(7);
    let table = exact_slot(0, object, 0x20, 1, vec![ModuleId(0)]);
    let mut plan = exact_plan(vec![table], vec![exact_module(0, object)]);
    plan.add_provisional_get_function_list(ProvisionalGetFunctionList {
        module: ModuleId(0),
        object,
        object_path: "/opt/p11.so".into(),
        file_offset: 0x10,
    })
    .unwrap();
    assert!(!plan.object_attached_only_through_seeds(object));
}

#[test]
fn seed_only_attachment_is_per_object() {
    let seeded = PinnedObjectId(7);
    let published = PinnedObjectId(8);
    let table = exact_slot(0, published, 0x20, 1, vec![ModuleId(1)]);
    let mut plan = exact_plan(
        vec![table],
        vec![exact_module(0, seeded), exact_module(1, published)],
    );
    plan.add_provisional_get_function_list(ProvisionalGetFunctionList {
        module: ModuleId(0),
        object: seeded,
        object_path: "/opt/p11.so".into(),
        file_offset: 0x10,
    })
    .unwrap();
    assert!(plan.object_attached_only_through_seeds(seeded));
    assert!(!plan.object_attached_only_through_seeds(published));
}

#[test]
fn retired_table_slot_still_proves_publication() {
    let object = PinnedObjectId(7);
    let table = exact_slot(0, object, 0x20, 1, vec![ModuleId(0)]);
    let mut plan = exact_plan(vec![table], vec![exact_module(0, object)]);
    plan.add_provisional_get_function_list(ProvisionalGetFunctionList {
        module: ModuleId(0),
        object,
        object_path: "/opt/p11.so".into(),
        file_offset: 0x10,
    })
    .unwrap();
    plan.deactivate(0);
    assert!(!plan.object_attached_only_through_seeds(object));
}

/// View-collapse fix8 F1: a provisional seed whose retired key
/// cleared revivable reoccupies its old cell instead of burning a
/// fresh one per retry. Without clearance, at a wrong position, or
/// against a mismatched retired slot, the seed fails closed to a
/// fresh cell.
#[test]
fn provisional_seed_revives_a_cleared_retired_cell_in_place() {
    let object = PinnedObjectId(7);
    let mut plan = provisional_plan(object);
    let seed = |file_offset| ProvisionalGetFunctionList {
        module: ModuleId(0),
        object,
        object_path: "/opt/p11.so".into(),
        file_offset,
    };
    let first = plan
        .add_provisional_get_function_list(seed(0x10))
        .unwrap()
        .unwrap();
    assert_eq!(first.index, 0);
    let key = AttachKey::of(&first);
    plan.deactivate(0);
    assert_eq!(plan.slot_index_for_key(key), None);
    // No clearance: a fresh cell, fail closed.
    let fresh = plan
        .add_provisional_get_function_list(seed(0x10))
        .unwrap()
        .unwrap();
    assert_eq!(fresh.index, 1);
    assert_eq!(plan.slots.len(), 2);
    plan.deactivate(1);
    // A clearance for a position with no retired memory fails
    // closed at validation (the retired key sits at 1, not 99).
    plan.set_revivable(BTreeMap::from([(key, RetiredPositions::at(false, 99))]));
    assert!(plan.validate_slot_index().is_err());
    // The cleared, matching cell revives in place: same index, no
    // growth, key re-indexed, retirement cleared, still valid.
    plan.set_revivable(BTreeMap::from([(key, RetiredPositions::at(false, 1))]));
    let revived = plan
        .add_provisional_get_function_list(seed(0x10))
        .unwrap()
        .unwrap();
    assert_eq!(revived.index, 1);
    assert_eq!(plan.slots.len(), 2);
    assert_eq!(plan.slot_index_for_key(key), Some(1));
    assert!(!plan.retired_slots().contains(&1));
    assert!(plan.validate_slot_index().is_ok());
    // Active again: a repeat placement is a no-op.
    assert!(
        plan.add_provisional_get_function_list(seed(0x10))
            .unwrap()
            .is_none()
    );
    // A retired slot that no longer matches fails closed even with
    // a position-matching clearance.
    let other = plan
        .add_provisional_get_function_list(seed(0x20))
        .unwrap()
        .unwrap();
    let other_key = AttachKey::of(&other);
    plan.deactivate(other.index);
    plan.slots[other.index as usize].names = vec!["C_Sign".into()];
    plan.set_revivable(BTreeMap::from([(
        other_key,
        RetiredPositions::at(false, other.index as usize),
    )]));
    let fresh = plan
        .add_provisional_get_function_list(seed(0x20))
        .unwrap()
        .unwrap();
    assert_eq!(fresh.index, 3);
    assert!(plan.validate_slot_index().is_ok());
}

/// F6: a provisional seed from a new pin of the same verified file
/// reoccupies the retired seed cell instead of burning one per pin
/// generation; a missing identity fails closed to a fresh cell.
#[test]
fn provisional_seed_revives_a_same_file_new_pin() {
    let old = PinnedObjectId(7);
    let new = PinnedObjectId(9);
    let seed = |object| ProvisionalGetFunctionList {
        module: ModuleId(0),
        object,
        object_path: "/opt/p11.so".into(),
        file_offset: 0x10,
    };
    let mut plan = provisional_plan(old);
    plan.object_identities
        .insert(old, test_identity(7, "sha-seed"));
    let first = plan
        .add_provisional_get_function_list(seed(old))
        .unwrap()
        .unwrap();
    assert_eq!(first.index, 0);
    plan.deactivate(0);
    plan.revivable.clone_from(&plan.retired_keys);
    plan.modules[0].object = new;
    plan.modules[0].key = ObjectKey {
        device: Device { major: 8, minor: 1 },
        inode: 9,
    };
    // Missing identity on the returning side: fail closed.
    let fresh = plan
        .add_provisional_get_function_list(seed(new))
        .unwrap()
        .unwrap();
    assert_eq!(fresh.index, 1, "no identity, no reclaim");
    plan.deactivate(1);
    plan.forget_retired_key(1);
    plan.revivable.clone_from(&plan.retired_keys);
    plan.object_identities
        .insert(new, test_identity(7, "sha-seed"));
    let revived = plan
        .add_provisional_get_function_list(seed(new))
        .unwrap()
        .unwrap();
    assert_eq!(revived.index, 0, "the same file reoccupies the seed cell");
    assert_eq!(plan.slots.len(), 2);
    assert_eq!(plan.provisional_get_function_list.len(), 1);
    assert!(plan.validate_slot_index().is_ok());
}

/// Seed path (tier-3 review of port3 fix2): a new pin's
/// `C_GetFunctionList` seed forward-flips onto another pin's
/// retired semantic cell of the same file — the seed-path side of
/// the cross-pin forward flip. The retired cell carries exactly
/// `C_GetFunctionList` under the merge-decoded nonzero descriptor
/// (its semantics still read count-only); the seed reoccupies
/// index 0 count-only, clears the retirement, and stays
/// sole-owned and valid. Without the flip the seed burns a fresh
/// index 1.
#[test]
fn provisional_seed_forward_flips_onto_a_retired_semantic_cell() {
    let old = PinnedObjectId(7);
    let new = PinnedObjectId(9);
    let seed = |object| ProvisionalGetFunctionList {
        module: ModuleId(0),
        object,
        object_path: "/opt/p11.so".into(),
        file_offset: 0x10,
    };
    let identity = test_identity(7, "sha-seed-flip");
    let mut plan = provisional_plan(old);
    plan.object_identities.insert(old, identity.clone());
    let first = plan
        .add_provisional_get_function_list(seed(old))
        .unwrap()
        .unwrap();
    assert_eq!(first.index, 0);
    // Promote the seed cell to the shape merge builds for an
    // authorized published `C_GetFunctionList`: the decoded
    // descriptor is nonzero even though its semantics read
    // count-only, so the retirement below is a semantic one.
    let (descriptor, ambiguous) =
        crate::kinds::descriptor_index(&["C_GetFunctionList".to_string()]);
    assert_ne!(descriptor, 0, "the decoded descriptor is semantic-shaped");
    assert!(!ambiguous);
    let slot = &mut plan.slots[0];
    slot.descriptor_index = descriptor;
    slot.semantics = crate::kinds::DESCRIPTORS[descriptor as usize];
    slot.semantic_authorized = true;
    plan.deactivate(0);
    assert_eq!(plan.slot_index_for_key(AttachKey::of(&first)), None);
    plan.revivable.clone_from(&plan.retired_keys);
    plan.modules[0].object = new;
    plan.modules[0].key = ObjectKey {
        device: Device { major: 8, minor: 1 },
        inode: 9,
    };
    plan.object_identities.insert(new, identity);
    let revived = plan
        .add_provisional_get_function_list(seed(new))
        .unwrap()
        .unwrap();
    assert_eq!(
        revived.index, 0,
        "the seed forward-flips onto the retired semantic cell"
    );
    assert_eq!(revived.descriptor_index, 0);
    assert!(!revived.semantic_authorized);
    assert_eq!(revived.names, ["C_GetFunctionList"]);
    assert_eq!(plan.slots.len(), 1, "no fresh cell burns");
    assert_eq!(plan.slot_index_for_key(AttachKey::of(&revived)), Some(0));
    assert!(!plan.retired_slots().contains(&0));
    assert_eq!(plan.module_of_slot(0), Some(ModuleId(0)));
    assert_eq!(plan.module_ambiguous, 0);
    assert_eq!(plan.provisional_get_function_list.len(), 1);
    assert!(plan.validate_slot_index().is_ok());
}

#[test]
fn tableless_rebuild_carries_provisional_without_attach_delta() {
    let object = PinnedObjectId(42);
    let key = ObjectKey {
        device: Device { major: 8, minor: 1 },
        inode: u64::from(object.0),
    };
    let mut plan = provisional_plan(object);
    let seeded = plan
        .add_provisional_get_function_list(ProvisionalGetFunctionList {
            module: ModuleId(0),
            object,
            object_path: "/opt/p11.so".into(),
            file_offset: 0x10,
        })
        .unwrap()
        .unwrap();
    let mut tableless = scanned_with(key, "/opt/p11.so", []);
    tableless.scanned.tables.clear();
    tableless.entry_objects.clear();
    tableless.forward_verified.clear();

    let rebuilt = plan.rebuild_from_sources(&[tableless], &[], &PinnedObjects::empty());
    assert_eq!(rebuilt.entries_seen, 0);
    assert_eq!(rebuilt.slots, [seeded]);
    assert_eq!(rebuilt.provisional_get_function_list.len(), 1);

    let delta = plan.extend_exact(rebuilt).unwrap();
    assert!(delta.new.is_empty());
    assert!(delta.replace.is_empty());
    assert!(delta.retire.is_empty());
    assert_eq!(plan.provisional_get_function_list.len(), 1);
}

#[test]
fn real_table_reuses_provisional_slot_and_removes_marker() {
    let object = PinnedObjectId(42);
    let key = ObjectKey {
        device: Device { major: 8, minor: 1 },
        inode: u64::from(object.0),
    };
    let mut plan = provisional_plan(object);
    let seeded = plan
        .add_provisional_get_function_list(ProvisionalGetFunctionList {
            module: ModuleId(0),
            object,
            object_path: "/opt/p11.so".into(),
            file_offset: 0x10,
        })
        .unwrap()
        .unwrap();
    let mut table = scanned_with(key, "/opt/p11.so", [0x10]);
    table.scanned.tables[0].entries[0].name = "C_GetFunctionList";

    let rebuilt = plan.rebuild_from_sources(&[table], &[], &PinnedObjects::empty());
    assert_eq!(rebuilt.entries_seen, 1);
    assert!(rebuilt.provisional_get_function_list.is_empty());
    assert_eq!(rebuilt.slots.len(), 1);
    assert_eq!(rebuilt.slots[0].index, seeded.index);

    let delta = plan.extend_exact(rebuilt).unwrap();
    assert!(delta.new.is_empty());
    assert!(delta.replace.is_empty());
    assert!(delta.retire.is_empty());
    assert!(plan.provisional_get_function_list.is_empty());
    assert_eq!(plan.entries_seen, 1);
    assert_eq!(plan.slots[0].names, ["C_GetFunctionList"]);
}

#[test]
fn provider_retirement_prunes_provisional_marker_with_slot() {
    let object = PinnedObjectId(7);
    let mut plan = provisional_plan(object);
    let seeded = plan
        .add_provisional_get_function_list(ProvisionalGetFunctionList {
            module: ModuleId(0),
            object,
            object_path: "/opt/p11.so".into(),
            file_offset: 0x10,
        })
        .unwrap()
        .unwrap();

    let retired = plan.retire_unpinned_targets(&PinnedObjects::empty(), 0);
    assert_eq!(retired.as_slice(), std::slice::from_ref(&seeded));
    assert!(!plan.is_active(seeded.index));
    assert!(plan.provisional_get_function_list.is_empty());
}

#[test]
fn latched_ambiguity_keeps_a_provisional_target_through_tableless_rebuild() {
    let object = PinnedObjectId(42);
    let key = ObjectKey {
        device: Device { major: 8, minor: 1 },
        inode: u64::from(object.0),
    };
    let mut plan = provisional_plan(object);
    let seeded = plan
        .add_provisional_get_function_list(ProvisionalGetFunctionList {
            module: ModuleId(0),
            object,
            object_path: "/opt/p11.so".into(),
            file_offset: 0x10,
        })
        .unwrap()
        .unwrap();
    let mut ambiguous = plan.clone();
    ambiguous.aggregate_owners[0] = AggregateOwner::Ambiguous;

    assert!(plan.latch_ambiguity_from(&ambiguous));
    assert!(plan.validate_slot_index().is_ok());
    assert_eq!(plan.module_of_slot(seeded.index), None);
    assert!(plan.slot_is_module_ambiguous(seeded.index));
    assert_eq!(plan.provisional_get_function_list.len(), 1);

    let mut tableless = scanned_with(key, "/opt/p11.so", []);
    tableless.scanned.tables.clear();
    tableless.entry_objects.clear();
    tableless.forward_verified.clear();
    let rebuilt = plan.rebuild_from_sources(&[tableless], &[], &PinnedObjects::empty());
    let delta = plan.extend_exact(rebuilt).unwrap();
    assert!(delta.new.is_empty());
    assert!(delta.replace.is_empty());
    assert!(delta.retire.is_empty());
    assert_eq!(plan.provisional_get_function_list.len(), 1);
    assert!(plan.slot_is_module_ambiguous(seeded.index));

    let mut table = scanned_with(key, "/opt/p11.so", [0x10]);
    table.scanned.tables[0].entries[0].name = "C_GetFunctionList";
    let rebuilt = plan.rebuild_from_sources(&[table], &[], &PinnedObjects::empty());
    let delta = plan.extend_exact(rebuilt).unwrap();
    assert!(delta.new.is_empty());
    assert!(delta.replace.is_empty());
    assert!(delta.retire.is_empty());
    assert!(plan.provisional_get_function_list.is_empty());
    assert_eq!(plan.slots[seeded.index as usize].descriptor_index, 0);
    assert!(plan.slot_is_module_ambiguous(seeded.index));
}

#[test]
fn provisional_get_function_list_refuses_capacity() {
    let object = PinnedObjectId(7);
    let slots = (0..MAX_SLOTS)
        .map(|index| exact_slot(index, object, u64::from(index) * 8, 0, vec![ModuleId(0)]))
        .collect();
    let mut plan = exact_plan(slots, vec![exact_module(0, object)]);

    let error = plan
        .add_provisional_get_function_list(ProvisionalGetFunctionList {
            module: ModuleId(0),
            object,
            object_path: "/opt/p11.so".into(),
            file_offset: 0x10000,
        })
        .unwrap_err();

    assert!(error.contains(&MAX_SLOTS.to_string()), "{error}");
    assert!(plan.provisional_get_function_list.is_empty());
    assert_eq!(plan.slots.len(), MAX_SLOTS as usize);
}

#[test]
fn provisional_index_validation_rejects_stale_retired_and_mismatched_entries() {
    let object = PinnedObjectId(7);
    let key = AttachKey {
        object,
        file_offset: 0x10,
    };

    let mut stale = provisional_plan(object);
    stale.provisional_get_function_list.insert(key, object);
    assert!(stale.validate_slot_index().is_err());

    let mut retired = provisional_plan(object);
    let seeded = retired
        .add_provisional_get_function_list(ProvisionalGetFunctionList {
            module: ModuleId(0),
            object,
            object_path: "/opt/p11.so".into(),
            file_offset: 0x10,
        })
        .unwrap()
        .unwrap();
    retired.deactivate(seeded.index);
    retired.provisional_get_function_list.insert(key, object);
    assert!(retired.validate_slot_index().is_err());

    let mut mismatched = provisional_plan(object);
    mismatched
        .add_provisional_get_function_list(ProvisionalGetFunctionList {
            module: ModuleId(0),
            object,
            object_path: "/opt/p11.so".into(),
            file_offset: 0x10,
        })
        .unwrap();
    mismatched
        .provisional_get_function_list
        .insert(key, PinnedObjectId(8));
    assert!(mismatched.validate_slot_index().is_err());

    let mut unowned = provisional_plan(object);
    unowned
        .add_provisional_get_function_list(ProvisionalGetFunctionList {
            module: ModuleId(0),
            object,
            object_path: "/opt/p11.so".into(),
            file_offset: 0x10,
        })
        .unwrap();
    unowned.aggregate_owners[0] = AggregateOwner::Unowned;
    assert!(unowned.validate_slot_index().is_err());

    let mut wrong_owner = exact_plan(
        vec![],
        vec![exact_module(0, object), exact_module(1, PinnedObjectId(8))],
    );
    wrong_owner
        .add_provisional_get_function_list(ProvisionalGetFunctionList {
            module: ModuleId(0),
            object,
            object_path: "/opt/p11.so".into(),
            file_offset: 0x10,
        })
        .unwrap();
    wrong_owner.aggregate_owners[0] = AggregateOwner::Sole(ModuleId(1));
    assert!(wrong_owner.validate_slot_index().is_err());
}

fn discovered_for_capacity(
    object: PinnedObjectId,
    path: &'static str,
    targets: impl IntoIterator<Item = (PinnedObjectId, u64)>,
) -> Discovered<'static> {
    let targets: Vec<_> = targets
        .into_iter()
        .map(|(object, file_offset)| Target {
            name: "C_Sign",
            object,
            object_path: "/proc/self/fd/target",
            file_offset,
            fork_safe: false,
            semantic_authorized: true,
            standard_layout_evidence: None,
            reproven_unfinished: false,
            name_authorized: true,
            unproven: None,
            table: None,
            ordinal: None,
            aliases: Vec::new(),
        })
        .collect();
    Discovered {
        object,
        key: ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: u64::from(object.0),
        },
        path,
        module_named: false,
        source: "manifest",
        tables: vec![],
        interfaces: 0,
        surfaces: vec![],
        entries_seen: targets.len(),
        targets,
        skipped: vec![],
        scan_evidence: None,
    }
}

#[test]
fn extend_exact_keeps_initial_slots_and_indices_unchanged() {
    let object = PinnedObjectId(1);
    let descriptor = crate::kinds::function_id("C_Sign").unwrap() + 1;
    let mut plan = exact_plan(
        vec![exact_slot(0, object, 0x10, descriptor, vec![ModuleId(0)])],
        vec![exact_module(0, object)],
    );
    let initial = plan.clone();

    let delta = plan.extend_exact(initial.clone()).unwrap();

    assert!(delta.new.is_empty());
    assert!(delta.replace.is_empty());
    assert!(delta.retire.is_empty());
    assert_eq!(plan, initial);
}

#[test]
fn retired_slot_keeps_its_aggregate_owner() {
    let object = PinnedObjectId(1);
    let descriptor = crate::kinds::function_id("C_Sign").unwrap() + 1;
    let mut plan = exact_plan(
        vec![exact_slot(0, object, 0x10, descriptor, vec![ModuleId(0)])],
        vec![exact_module(0, object)],
    );
    let frozen = plan.slots[0].clone();

    plan.extend_exact(exact_plan(vec![], vec![])).unwrap();

    assert!(!plan.is_active(0));
    assert_eq!(plan.active_module_of_slot(0), None);
    assert_eq!(plan.module_of_slot(0), Some(ModuleId(0)));
    assert_eq!(plan.slots[0], frozen);
}

#[test]
fn retiring_an_unpinned_target_keeps_latched_ambiguity_on_a_new_cell() {
    let object = PinnedObjectId(1);
    let descriptor = crate::kinds::function_id("C_Sign").unwrap() + 1;
    let mut plan = exact_plan(
        vec![
            exact_slot(0, object, 0x10, descriptor, vec![ModuleId(0)]),
            exact_slot(1, object, 0x20, descriptor, vec![ModuleId(0), ModuleId(1)]),
        ],
        vec![exact_module(0, object)],
    );
    assert_eq!(plan.module_ambiguous, 1);

    // Nothing is pinned any more and no cell was accepted before this
    // candidate, so slot 0 loses its sole owner and slot 1 stays ambiguous.
    let retired = plan.retire_unpinned_targets(&PinnedObjects::empty(), 0);

    assert_eq!(retired.len(), 2);
    assert_eq!(plan.slots.len(), 2, "allocated cells are never given back");
    assert_eq!(plan.module_of_slot(0), None);
    assert_eq!(plan.module_of_slot(1), None);
    assert!(plan.slot_is_module_ambiguous(1), "ambiguity stays sticky");
    assert_eq!(plan.module_ambiguous, 1);
    assert!(plan.modules.is_empty());
}

#[test]
fn a_new_active_owner_makes_the_aggregate_owner_permanently_ambiguous() {
    let first = PinnedObjectId(1);
    let second = PinnedObjectId(2);
    let target = PinnedObjectId(3);
    let descriptor = crate::kinds::function_id("C_Sign").unwrap() + 1;
    let mut plan = exact_plan(
        vec![exact_slot(0, target, 0x10, descriptor, vec![ModuleId(0)])],
        vec![exact_module(0, first)],
    );

    let delta = plan
        .extend_exact(exact_plan(
            vec![exact_slot(0, target, 0x10, descriptor, vec![ModuleId(0)])],
            vec![exact_module(0, second)],
        ))
        .unwrap();

    assert_eq!(plan.active_module_of_slot(0), Some(ModuleId(1)));
    assert_eq!(plan.module_of_slot(0), None);
    assert_eq!(plan.module_ambiguous, 1);
    assert_eq!(plan.slots[0].descriptor_index, 0);
    assert_eq!(delta.replace.len(), 1);

    plan.extend_exact(exact_plan(
        vec![exact_slot(0, target, 0x10, descriptor, vec![ModuleId(0)])],
        vec![exact_module(0, second)],
    ))
    .unwrap();
    assert_eq!(plan.module_of_slot(0), None, "ambiguity is sticky");
}

#[test]
fn engine_assigned_module_id_survives_a_new_pinned_object() {
    let first = PinnedObjectId(1);
    let reloaded = PinnedObjectId(2);
    let target = PinnedObjectId(3);
    let stable = ModuleId(7);
    let descriptor = crate::kinds::function_id("C_Sign").unwrap() + 1;
    let mut plan = exact_plan(
        vec![exact_slot(0, target, 0x10, descriptor, vec![stable])],
        vec![exact_module(stable.0, first)],
    );

    let delta = plan
        .extend_exact_with_stable_module_ids(exact_plan(
            vec![exact_slot(0, target, 0x10, descriptor, vec![stable])],
            vec![exact_module(stable.0, reloaded)],
        ))
        .unwrap();

    assert!(delta.replace.is_empty());
    assert_eq!(plan.active_module_of_slot(0), Some(stable));
    assert_eq!(plan.module_of_slot(0), Some(stable));
    assert_eq!(plan.modules[0].id, stable);
}

#[test]
fn an_unowned_aggregate_cell_cannot_be_retroactively_attributed() {
    let module = PinnedObjectId(1);
    let target = PinnedObjectId(2);
    let descriptor = crate::kinds::function_id("C_Sign").unwrap() + 1;
    let mut unowned = exact_slot(0, target, 0x10, descriptor, vec![]);
    unowned.descriptor_index = 0;
    unowned.semantics = SlotSemantics::COUNT_ONLY;
    unowned.semantic_authorized = false;
    let mut plan = exact_plan(vec![unowned], vec![]);

    plan.extend_exact_with_stable_module_ids(exact_plan(
        vec![exact_slot(0, target, 0x10, descriptor, vec![ModuleId(7)])],
        vec![exact_module(7, module)],
    ))
    .unwrap();

    assert_eq!(plan.module_of_slot(0), None);
    assert!(!plan.slot_is_module_ambiguous(0));
    assert_eq!(plan.slots[0].descriptor_index, 0);
}

#[test]
fn extend_exact_allocates_one_monotonic_slot_for_a_new_exact_target() {
    let object = PinnedObjectId(1);
    let descriptor = crate::kinds::function_id("C_Sign").unwrap() + 1;
    let mut plan = exact_plan(
        vec![exact_slot(0, object, 0x10, descriptor, vec![ModuleId(0)])],
        vec![exact_module(0, object)],
    );
    let rebuilt = exact_plan(
        vec![
            exact_slot(0, object, 0x10, descriptor, vec![ModuleId(0)]),
            exact_slot(1, object, 0x20, descriptor, vec![ModuleId(0)]),
        ],
        vec![exact_module(0, object)],
    );

    let delta = plan.extend_exact(rebuilt).unwrap();

    assert_eq!(delta.new.len(), 1);
    assert_eq!(delta.new[0].index, 1);
    assert_eq!(
        p11scope_ebpf_common::attach_cookie(delta.new[0].index, delta.new[0].descriptor_index),
        (u64::from(descriptor) << 32) | 1
    );
    assert!(plan.is_active(1));
}

#[test]
fn extend_exact_merges_existing_metadata_without_another_attachment() {
    let object = PinnedObjectId(1);
    let descriptor = crate::kinds::function_id("C_Sign").unwrap() + 1;
    let mut plan = exact_plan(
        vec![exact_slot(0, object, 0x10, descriptor, vec![ModuleId(0)])],
        vec![exact_module(0, object)],
    );
    let mut rebuilt = plan.clone();
    rebuilt.slots[0].object_path = "/new/metadata-only-path.so".into();

    let delta = plan.extend_exact(rebuilt).unwrap();

    assert!(delta.new.is_empty());
    assert!(delta.replace.is_empty());
    assert!(delta.retire.is_empty());
    assert_eq!(plan.slots[0].object_path, "/new/metadata-only-path.so");
}

#[test]
fn extend_exact_merges_agreeing_alias_metadata_without_changing_the_cookie() {
    let object = PinnedObjectId(1);
    let set_pin = crate::kinds::function_id("C_SetPIN").unwrap() + 1;
    let init_pin = crate::kinds::function_id("C_InitPIN").unwrap() + 1;
    let mut initial = exact_slot(0, object, 0x10, set_pin, vec![ModuleId(0)]);
    initial.names = vec!["C_SetPIN".into()];
    let mut plan = exact_plan(vec![initial], vec![exact_module(0, object)]);
    let mut rebuilt = exact_slot(0, object, 0x10, init_pin, vec![ModuleId(0)]);
    rebuilt.names = vec!["C_InitPIN".into(), "C_SetPIN".into()];
    rebuilt.aliased = true;

    let delta = plan
        .extend_exact(exact_plan(vec![rebuilt], vec![exact_module(0, object)]))
        .unwrap();

    assert!(delta.new.is_empty());
    assert!(delta.replace.is_empty());
    assert_eq!(plan.slots[0].descriptor_index, set_pin);
    assert_eq!(plan.slots[0].names, ["C_InitPIN", "C_SetPIN"]);
}

#[test]
fn extend_exact_keeps_frozen_count_only_when_one_shared_owner_survives() {
    let first = PinnedObjectId(1);
    let surviving = PinnedObjectId(2);
    let target = PinnedObjectId(3);
    let descriptor = crate::kinds::function_id("C_Sign").unwrap() + 1;
    let mut shared = exact_slot(0, target, 0x10, 0, vec![ModuleId(0), ModuleId(1)]);
    shared.names.push("C_SignRecover".into());
    shared.aliased = true;
    let mut plan = exact_plan(
        vec![shared],
        vec![exact_module(0, first), exact_module(1, surviving)],
    );
    let rebuilt = exact_plan(
        vec![exact_slot(0, target, 0x10, descriptor, vec![ModuleId(1)])],
        vec![exact_module(1, surviving)],
    );

    let delta = plan.extend_exact(rebuilt).unwrap();

    assert!(delta.new.is_empty());
    assert!(
        delta.replace.is_empty(),
        "the frozen cookie is not replaced"
    );
    assert!(delta.retire.is_empty());
    assert_eq!(plan.slots[0].descriptor_index, 0);
    assert_eq!(plan.slots[0].semantics, SlotSemantics::COUNT_ONLY);
    assert_eq!(plan.slots[0].module_ids, [ModuleId(1)]);
    assert_eq!(plan.slots[0].names, ["C_Sign", "C_SignRecover"]);
    assert!(plan.slots[0].aliased);
    assert_eq!(plan.module_of_slot(0), None);
    assert_eq!(plan.module_ambiguous, 1);
}

#[test]
fn refused_shared_candidate_latches_only_the_current_exact_slot() {
    let first = PinnedObjectId(1);
    let second = PinnedObjectId(2);
    let target = PinnedObjectId(3);
    let descriptor = crate::kinds::function_id("C_Sign").unwrap() + 1;
    let mut plan = exact_plan(
        vec![exact_slot(0, target, 0x10, descriptor, vec![ModuleId(0)])],
        vec![exact_module(0, first)],
    );
    let original_slots = plan.slots.clone();
    let mut shared = exact_slot(0, target, 0x10, 0, vec![ModuleId(0), ModuleId(1)]);
    shared.semantic_ambiguous = true;
    let mut candidate = plan.clone();
    let delta = candidate
        .extend_exact(exact_plan(
            vec![shared],
            vec![exact_module(0, first), exact_module(1, second)],
        ))
        .unwrap();
    assert_eq!(delta.replace.len(), 1);

    assert!(plan.latch_ambiguity_from(&candidate));

    assert_eq!(plan.slots, original_slots, "candidate topology stays local");
    assert_eq!(plan.slots[0].descriptor_index, descriptor);
    assert_eq!(plan.module_of_slot(0), None);
    assert_eq!(plan.module_ambiguous, 1);
    assert!(
        !plan.latch_ambiguity_from(&candidate),
        "the capture-lifetime loss fact is idempotent"
    );

    let sole_owner = exact_plan(
        vec![exact_slot(0, target, 0x10, descriptor, vec![ModuleId(0)])],
        vec![exact_module(0, first)],
    );
    plan.extend_exact(sole_owner.clone()).unwrap();
    assert_eq!(plan.slots[0].descriptor_index, descriptor);
    assert_eq!(plan.module_of_slot(0), None);
    assert_eq!(
        plan.effective_semantics(&plan.slots[0]),
        SlotSemantics::COUNT_ONLY
    );
    plan.extend_exact(sole_owner).unwrap();

    plan.extend_exact(candidate).unwrap();
    assert_eq!(plan.slots[0].descriptor_index, 0);
    assert_eq!(plan.module_of_slot(0), None);
    assert_eq!(plan.module_ambiguous, 1);
}

/// Named heuristic growth after retirement stays under the Detailed
/// reserve: with retired churn, allocated slots already exceed the open
/// ceiling, so heuristic fresh endpoints refuse honestly (protecting a
/// later exact table), instead of fitting one more prefix.
#[test]
fn extend_exact_refuses_heuristic_growth_after_retirement_under_reserve() {
    let old = PinnedObjectId(10);
    let old_key = ObjectKey {
        device: Device { major: 8, minor: 1 },
        inode: u64::from(old.0),
    };
    let mut plan = exact_plan(
        (0..MAX_SLOTS - 1)
            .map(|index| exact_slot(index, old, u64::from(index) * 8, 0, vec![ModuleId(0)]))
            .collect(),
        vec![exact_module(0, old)],
    );
    plan.extend_exact(exact_plan(
        (0..MAX_SLOTS - 12)
            .map(|index| exact_slot(index, old, u64::from(index) * 8, 0, vec![ModuleId(0)]))
            .collect(),
        vec![exact_module(0, old)],
    ))
    .unwrap();

    let crossing = PinnedObjectId(11);
    let later = PinnedObjectId(12);
    let pinned = PinnedObjects::empty();
    let rebuilt = plan.rebuild_from_sources(
        &[
            scanned_with(
                old_key,
                "/opt/old.so",
                (0..MAX_SLOTS - 12).map(|index| u64::from(index) * 8),
            ),
            scanned_with(
                ObjectKey {
                    device: Device { major: 8, minor: 1 },
                    inode: u64::from(crossing.0),
                },
                "/opt/crossing.so",
                [0x1000, 0x1008, 0x1010],
            ),
            scanned_with(
                ObjectKey {
                    device: Device { major: 8, minor: 1 },
                    inode: u64::from(later.0),
                },
                "/opt/later.so",
                [0x2000],
            ),
        ],
        &[],
        &pinned,
    );

    let delta = plan.extend_exact(rebuilt).unwrap();

    assert_eq!(delta.new.len(), 0);
    assert!(plan.slots.iter().all(|slot| slot.object != crossing));
    assert!(plan.slots.iter().all(|slot| slot.object != later));
    assert_eq!(
        plan.modules
            .iter()
            .map(|module| module.id)
            .collect::<Vec<_>>(),
        [ModuleId(0)]
    );
    assert_eq!(plan.modules_skipped.len(), 2);
    assert_eq!(plan.modules_skipped[0].subject, "/opt/crossing.so");
    assert_eq!(plan.modules_skipped[1].subject, "/opt/later.so");
}

/// Omission details with no holders and no remedies, for shape tests.
fn plain_omission(
    omitted: usize,
    capacity: usize,
    in_use: usize,
    retired: usize,
    kept: usize,
) -> GrowthOmission<'static> {
    GrowthOmission {
        omitted,
        capacity,
        in_use,
        retired,
        kept,
        policy: AdmissionPolicy::detailed(),
        holders: &[],
        provider_remedies: false,
        counter_hint: false,
    }
}

/// The omission record reads right in the singular and the plural, and
/// keeps the prefix `is_growth_omission` and its consumers key on.
#[test]
fn growth_omission_reason_counts_endpoints_in_singular_and_plural() {
    assert_eq!(
        growth_omission_reason(&plain_omission(1, 512, 512, 0, 1)),
        "admitted module needs 1 more; only 512 attach slots are available; 512 are in use \
             (512 active, 0 retired) - 1 endpoint not attached; kept its 1 attached endpoint"
    );
    assert_eq!(
        growth_omission_reason(&plain_omission(2, 512, 511, 11, 500)),
        "admitted module needs 2 more; only 512 attach slots are available; 511 are in use \
             (500 active, 11 retired) - 2 endpoints not attached; kept its 500 attached endpoints"
    );
    // A provider omission names what holds the room and the remedies.
    let named = growth_omission_reason(&GrowthOmission {
        omitted: 104,
        capacity: 512,
        in_use: 447,
        retired: 0,
        kept: 1,
        policy: AdmissionPolicy::detailed(),
        holders: &[("/usr/lib/libp11-kit.so.0", 309)],
        provider_remedies: true,
        counter_hint: false,
    });
    assert!(
        named.contains("held by /usr/lib/libp11-kit.so.0 309"),
        "{named}"
    );
    assert!(named.contains("--exclude-module"), "{named}");
    assert!(is_growth_omission(&growth_omission_reason(
        &plain_omission(1, 512, 512, 0, 1)
    )));
    let whole = "module needs 2 more; only 512 attach slots are available; 511 are in use - \
                     refusing to attach a prefix";
    assert!(!is_growth_omission(whole));
    // The omitted count round-trips through the record the engine ranks.
    for omitted in [1, 2, 511, 2_113] {
        assert_eq!(
            growth_omitted_count(&growth_omission_reason(&plain_omission(
                omitted, 512, 511, 3, 7
            ))),
            Some(omitted)
        );
    }
    assert_eq!(growth_omitted_count(whole), None);
    assert_eq!(whole_refusal_needed_count(whole), Some(2));
    assert_eq!(
        whole_refusal_needed_count(&growth_omission_reason(&plain_omission(2, 512, 511, 3, 7))),
        None
    );
    assert_eq!(
        growth_omitted_count("admitted module needs many more;"),
        None
    );
}

/// The key a `scanned_with` fixture pins to `object`.
fn scanned_key(object: PinnedObjectId) -> ObjectKey {
    ObjectKey {
        device: Device { major: 8, minor: 1 },
        inode: u64::from(object.0),
    }
}

/// A provider already admitted on `admitted` count-only endpoints (the
/// shape a scan-derived plan has) at offsets `0, 8, …`, and the rebuilt
/// scan of it after it grew: a grown provider still exports every
/// function it had, so the scan lists every admitted offset plus
/// `growth` new ones past them.
fn grown_provider(
    object: PinnedObjectId,
    path: &str,
    admitted: u32,
    growth: u32,
) -> (AttachPlan, ReconciledModule) {
    let plan = exact_plan(
        (0..admitted)
            .map(|index| exact_slot(index, object, u64::from(index) * 8, 0, vec![ModuleId(0)]))
            .collect(),
        vec![exact_module(0, object)],
    );
    let grown = scanned_with(
        scanned_key(object),
        path,
        (0..admitted + growth).map(|index| u64::from(index) * 8),
    );
    (plan, grown)
}

/// Inventory admission in a shared scope keeps the GT-5 reserve: an
/// uncorroborated provider may take at most 3072 of the 4096 Inventory
/// endpoints (the inventory catalog's lowering shape); a named scope has
/// no reserve.
#[test]
fn inventory_shared_scope_keeps_the_uncorroborated_reserve() {
    let policy =
        AdmissionPolicy::Inventory(crate::capacity::InventoryBudget::new(4096, 4096 * 8).unwrap());
    let lower = |endpoints: u64, scope: AdmissionScope| {
        build_from_sources_for_policy_scoped(
            &[scanned_with(
                scanned_key(PinnedObjectId(7)),
                "/opt/heuristic.so",
                (0..endpoints).map(|index| index * 8),
            )],
            &[],
            &PinnedObjects::empty(),
            policy,
            scope,
        )
    };
    assert_eq!(shared_scope_reserve(4096), 1024);
    let fits = lower(3072, AdmissionScope::Shared);
    assert_eq!(fits.refused_modules().count(), 0);
    assert_eq!(fits.slots.len(), 3072);
    let over = lower(3073, AdmissionScope::Shared);
    assert_eq!(over.refused_modules().count(), 1);
    assert!(over.slots.is_empty());
    let named = lower(3073, AdmissionScope::Named);
    assert_eq!(named.refused_modules().count(), 0);
    assert_eq!(named.slots.len(), 3073);
}

/// G-03 (owner decision 2026-09-23): an admitted provider that grows past
/// capacity keeps every endpoint it had and only its growth is refused,
/// explicitly; a later provider that fits still takes the remaining slot.
/// Growth is modelled faithfully: the rebuilt scan lists every admitted
/// offset plus the two new ones, over the count-only endpoints a
/// scan-derived plan carries.
#[test]
fn capacity_rejection_keeps_a_grown_providers_endpoints_and_admits_a_later_module() {
    let existing = PinnedObjectId(10);
    let later = PinnedObjectId(12);
    let (mut plan, grown) = grown_provider(existing, "/opt/existing-crossing.so", MAX_SLOTS - 1, 2);
    let pinned = PinnedObjects::empty();
    let rebuilt = plan.rebuild_from_sources(
        &[
            grown,
            scanned_with(scanned_key(later), "/opt/later-fitting.so", [0x2000]),
        ],
        &[],
        &pinned,
    );

    assert_eq!(
        rebuilt
            .modules
            .iter()
            .map(|module| module.object)
            .collect::<Vec<_>>(),
        [existing, later],
        "the grown provider stays admitted beside the later one"
    );
    assert_eq!(rebuilt.modules_skipped.len(), 1);
    let omission = &rebuilt.modules_skipped[0];
    assert_eq!(omission.subject, "/opt/existing-crossing.so");
    assert!(
        omission.reason.starts_with("admitted module needs 2 more;"),
        "{omission:?}"
    );
    assert!(
        omission
            .reason
            .contains(&format!("only {MAX_SLOTS} attach slots are available")),
        "{omission:?}"
    );
    assert!(
        omission.reason.contains(&format!(
            "2 endpoints not attached; kept its {} attached endpoints",
            MAX_SLOTS - 1
        )),
        "{omission:?}"
    );

    let delta = plan.extend_exact(rebuilt).unwrap();

    assert!(
        delta.retire.is_empty(),
        "{} admitted endpoints retired",
        delta.retire.len()
    );
    assert!(delta.replace.is_empty());
    assert!((0..MAX_SLOTS - 1).all(|slot| plan.is_active(slot)));
    assert!(
        plan.slots[..MAX_SLOTS as usize - 1]
            .iter()
            .all(|slot| slot.object == existing && slot.module_ids == [ModuleId(0)])
    );
    assert_eq!(delta.new.len(), 1);
    assert_eq!(delta.new[0].index, MAX_SLOTS - 1);
    assert_eq!(delta.new[0].object, later);
    assert!(plan.is_active(MAX_SLOTS - 1));
    assert_eq!(
        plan.active_slot_count(),
        MAX_SLOTS as usize,
        "kept endpoints stay in the active set"
    );
    assert!(
        plan.slots
            .iter()
            .all(|slot| slot.object != existing || slot.file_offset < u64::from(MAX_SLOTS - 1) * 8),
        "no prefix of the growth is attached"
    );
    assert_eq!(
        plan.refused_modules()
            .map(|(object, _)| object)
            .collect::<Vec<_>>(),
        [existing]
    );
}

/// G-03 with no slot left at all: the grown provider keeps every
/// endpoint, its growth is refused and reported, and nothing else in the
/// plan changes.
#[test]
fn a_grown_provider_with_no_slot_left_keeps_its_endpoints_and_nothing_else_changes() {
    let existing = PinnedObjectId(10);
    // The scan names the object the way `exact_slot` does, so the kept
    // endpoints' metadata is byte-for-byte what the plan already holds.
    let (mut plan, grown) = grown_provider(existing, "/proc/self/fd/10", MAX_SLOTS, 2);
    let before = plan.clone();

    let rebuilt = plan.rebuild_from_sources(&[grown], &[], &PinnedObjects::empty());

    assert_eq!(
        rebuilt.slots.len(),
        MAX_SLOTS as usize,
        "every admitted endpoint and no growth"
    );
    assert_eq!(rebuilt.modules_skipped.len(), 1);
    let omission = &rebuilt.modules_skipped[0];
    assert_eq!(omission.subject, "/proc/self/fd/10");
    assert!(
        omission.reason.starts_with("admitted module needs 2 more;"),
        "{omission:?}"
    );
    assert!(
        omission.reason.contains(&format!(
            "{MAX_SLOTS} are in use ({MAX_SLOTS} active, 0 retired) - 2 endpoints not \
                 attached; kept its {MAX_SLOTS} attached endpoints"
        )),
        "M5: the holder list excludes the omitted module itself: {omission:?}"
    );
    assert!(
        omission.reason.contains("--exclude-module"),
        "omissions name the remedy: {omission:?}"
    );

    let delta = plan.extend_exact(rebuilt).unwrap();

    assert!(delta.new.is_empty());
    assert!(delta.replace.is_empty());
    assert!(delta.retire.is_empty());
    assert_eq!(plan.slots, before.slots, "no endpoint changed");
    assert_eq!(plan.active_slot_count(), MAX_SLOTS as usize);
    assert!((0..MAX_SLOTS).all(|slot| plan.module_of_slot(slot) == Some(ModuleId(0))));
    assert_eq!(plan.module_ambiguous, 0);
    assert_eq!(
        plan.modules
            .iter()
            .map(|module| (module.id, module.object))
            .collect::<Vec<_>>(),
        [(ModuleId(0), existing)]
    );
}

/// G-03, retry: the same grown sources applied again allocate nothing,
/// retire nothing, and leave exactly one omission record — a refused
/// growth is a fixed point, neither a capacity sink nor a growing list.
#[test]
fn reapplying_a_refused_growth_allocates_nothing_and_keeps_one_omission() {
    let existing = PinnedObjectId(10);
    let later = PinnedObjectId(12);
    let (mut plan, grown) = grown_provider(existing, "/opt/existing-crossing.so", MAX_SLOTS - 1, 2);
    let sources = [
        grown,
        scanned_with(scanned_key(later), "/opt/later-fitting.so", [0x2000]),
    ];
    let pinned = PinnedObjects::empty();

    let first = plan.rebuild_from_sources(&sources, &[], &pinned);
    let delta = plan.extend_exact(first).unwrap();
    assert!(delta.retire.is_empty(), "{} retired", delta.retire.len());
    assert_eq!(delta.new.len(), 1, "only the later provider is allocated");
    let settled = plan.clone();

    let second = plan.rebuild_from_sources(&sources, &[], &pinned);
    let delta = plan.extend_exact(second).unwrap();

    assert!(
        delta.new.is_empty(),
        "the refused growth burned {} slots",
        delta.new.len()
    );
    assert!(delta.replace.is_empty());
    assert!(delta.retire.is_empty());
    assert_eq!(plan.slots, settled.slots);
    assert_eq!(plan.active_slot_count(), MAX_SLOTS as usize);
    assert_eq!(plan.modules_skipped.len(), 1);
    assert_eq!(plan.modules_skipped[0].subject, "/opt/existing-crossing.so");
    assert!(
        plan.modules_skipped[0]
            .reason
            .starts_with("admitted module needs 2 more;"),
        "{:?}",
        plan.modules_skipped[0]
    );
    assert_eq!(plan.refused_modules().count(), 1);
}

/// The growth the owner named: an admitted provider builds a second
/// function table — published, as a live `C_GetFunctionList` return is —
/// that no longer fits. Its first table stays attached; the new table
/// stays visible as evidence and its endpoints are counted as omitted,
/// never spilled.
#[test]
fn a_provider_that_builds_a_second_table_past_capacity_keeps_its_first_table() {
    use crate::discovery::scan::{ScannedEntry, ScannedTable};

    let existing = PinnedObjectId(10);
    let (mut plan, mut grown) = grown_provider(existing, "/proc/self/fd/10", MAX_SLOTS - 4, 0);
    let key = scanned_key(existing);
    grown.scanned.tables.push(ScannedTable {
        version: (3, 0),
        walk: "full",
        entries: (0..8u64)
            .map(|index| ScannedEntry {
                name: "C_Sign",
                object: key,
                object_path: "/proc/self/fd/10".into(),
                file_offset: 0x10000 + index * 8,
            })
            .collect(),
        null_entries: vec![],
        unpinned: vec![],
        address: 0x9000,
        file_offset: Some(0x9000),
        live_return: true,
        manifest_supported: false,
        extension_impossible: false,
    });
    grown.entry_objects.push(vec![existing; 8]);
    grown.forward_verified.push(vec![false; 8]);
    let before = plan.clone();

    let rebuilt = plan.rebuild_from_sources(&[grown], &[], &PinnedObjects::empty());

    assert_eq!(rebuilt.slots.len(), MAX_SLOTS as usize - 4);
    assert_eq!(
        rebuilt.modules[0].tables.len(),
        2,
        "the refused table is still reported as discovered"
    );
    assert_eq!(
        rebuilt.uncorroborated_candidates, 0,
        "a published table is omitted, never spilled"
    );
    assert_eq!(rebuilt.modules_skipped.len(), 1);
    assert!(
        rebuilt.modules_skipped[0]
            .reason
            .starts_with("admitted module needs 8 more;"),
        "{:?}",
        rebuilt.modules_skipped[0]
    );

    let delta = plan.extend_exact(rebuilt).unwrap();

    assert!(delta.new.is_empty());
    assert!(delta.replace.is_empty());
    assert!(delta.retire.is_empty());
    assert_eq!(plan.slots, before.slots);
    assert_eq!(plan.active_slot_count(), MAX_SLOTS as usize - 4);
}

/// A refused growth whose strongest table is a new heuristic one holding
/// none of the endpoints the provider had: that table's endpoints are all
/// in the omission record, so it is not also counted as spill (G-03).
#[test]
fn a_refused_growths_strongest_heuristic_table_is_counted_once() {
    use crate::discovery::scan::{ScannedEntry, ScannedTable};

    let existing = PinnedObjectId(10);
    let (mut plan, mut grown) = grown_provider(existing, "/proc/self/fd/10", MAX_SLOTS - 1, 0);
    let key = scanned_key(existing);
    // Equal heuristic evidence keeps discovery order, so the new table,
    // decoded first, is the strongest one.
    grown.scanned.tables.insert(
        0,
        ScannedTable {
            version: (2, 40),
            walk: "full",
            entries: (0..2u64)
                .map(|index| ScannedEntry {
                    name: "C_Sign",
                    object: key,
                    object_path: "/proc/self/fd/10".into(),
                    file_offset: 0x10000 + index * 8,
                })
                .collect(),
            null_entries: vec![],
            unpinned: vec![],
            address: 0x6000,
            file_offset: Some(0x9000),
            live_return: false,
            manifest_supported: false,
            extension_impossible: false,
        },
    );
    grown.entry_objects.insert(0, vec![existing; 2]);
    grown.forward_verified.insert(0, vec![false; 2]);
    let before = plan.clone();

    let rebuilt = plan.rebuild_from_sources(&[grown], &[], &PinnedObjects::empty());

    assert_eq!(rebuilt.slots.len(), MAX_SLOTS as usize - 1);
    assert_eq!(rebuilt.modules_skipped.len(), 1);
    assert!(
        rebuilt.modules_skipped[0]
            .reason
            .starts_with("admitted module needs 2 more;"),
        "{:?}",
        rebuilt.modules_skipped[0]
    );
    assert_eq!(
        rebuilt.uncorroborated_candidates, 0,
        "the refused table is reported once, in the omission record"
    );
    let delta = plan.extend_exact(rebuilt).unwrap();
    assert!(delta.new.is_empty() && delta.replace.is_empty() && delta.retire.is_empty());
    assert_eq!(plan.slots, before.slots);
}

/// G-03 for a whole-decided family (whole-branch review finding 1): the
/// refused growth's new table sorts first and repeats one kept endpoint.
/// Five heuristic tables are a closure array, so the complete union is
/// refused at the ceiling and the kept-only retry must keep every kept
/// endpoint — the newcomer must not spill the old fourth table and retire
/// its previously attached endpoint.
#[test]
fn a_refused_growths_new_table_does_not_spill_a_kept_heuristic_table() {
    use crate::discovery::scan::{ScannedEntry, ScannedTable};

    let existing = PinnedObjectId(10);
    let filler = PinnedObjectId(12);
    let key = scanned_key(existing);
    // Four kept endpoints, one per heuristic table, plus filler to one
    // slot short of the ceiling.
    let mut slots: Vec<Slot> = (0..4u32)
        .map(|index| exact_slot(index, existing, u64::from(index) * 8, 0, vec![ModuleId(0)]))
        .collect();
    slots.extend((0..MAX_SLOTS - 5).map(|index| {
        exact_slot(
            4 + index,
            filler,
            0x2000 + u64::from(index) * 8,
            0,
            vec![ModuleId(1)],
        )
    }));
    let mut plan = exact_plan(
        slots,
        vec![exact_module(0, existing), exact_module(1, filler)],
    );

    // The regrown scan: a new heuristic table decoded first — equal
    // evidence keeps discovery order, so it sorts first — repeating kept
    // offset 0 and adding two endpoints, then the four old tables with
    // their kept endpoints.
    let table = |address: u64, file_offset: u64, offsets: &[u64]| ScannedTable {
        version: (2, 40),
        walk: "full",
        entries: offsets
            .iter()
            .map(|offset| ScannedEntry {
                name: "C_Sign",
                object: key,
                object_path: "/proc/self/fd/10".into(),
                file_offset: *offset,
            })
            .collect(),
        null_entries: vec![],
        unpinned: vec![],
        address,
        file_offset: Some(file_offset),
        live_return: false,
        manifest_supported: false,
        extension_impossible: false,
    };
    let mut grown = scanned_with(key, "/proc/self/fd/10", []);
    grown.scanned.tables = vec![
        table(0x9000, 0x9000, &[0, 0x10000, 0x10008]),
        table(0x7000, 0x0000, &[0]),
        table(0x7100, 0x1000, &[8]),
        table(0x7200, 0x2000, &[16]),
        table(0x7300, 0x3000, &[24]),
    ];
    grown.entry_objects = vec![
        vec![existing; 3],
        vec![existing],
        vec![existing],
        vec![existing],
        vec![existing],
    ];
    grown.forward_verified = vec![
        vec![false; 3],
        vec![false],
        vec![false],
        vec![false],
        vec![false],
    ];
    let filler_scan = scanned_with(
        scanned_key(filler),
        "/proc/self/fd/12",
        (0..MAX_SLOTS - 5).map(|index| 0x2000 + u64::from(index) * 8),
    );

    let rebuilt = plan.rebuild_from_sources(&[grown, filler_scan], &[], &PinnedObjects::empty());

    assert_eq!(rebuilt.modules_skipped.len(), 1);
    assert!(
        rebuilt.modules_skipped[0]
            .reason
            .starts_with("admitted module needs 2 more;"),
        "{:?}",
        rebuilt.modules_skipped[0]
    );
    assert!(
        rebuilt.modules_skipped[0]
            .reason
            .contains("2 endpoints not attached; kept its 4 attached endpoints"),
        "{:?}",
        rebuilt.modules_skipped[0]
    );
    assert_eq!(
        rebuilt.uncorroborated_candidates, 0,
        "kept tables are admitted, never spilled"
    );
    let kept: Vec<u64> = rebuilt
        .slots
        .iter()
        .filter(|slot| slot.object == existing)
        .map(|slot| slot.file_offset)
        .collect();
    assert_eq!(kept, [0, 8, 16, 24], "every kept endpoint stays slotted");

    let delta = plan.extend_exact(rebuilt).unwrap();

    assert!(
        delta.retire.is_empty(),
        "{} kept endpoints retired",
        delta.retire.len()
    );
    assert!(delta.new.is_empty());
    assert!(delta.replace.is_empty());
    assert_eq!(plan.active_slot_count(), MAX_SLOTS as usize - 1);
}

/// G1 (G-03 hole): growth on a NON-leading table must not spill kept
/// endpoints silently. T1 holds one kept endpoint and T2 one kept
/// endpoint plus two new ones, with one slot free. T2's budget failure
/// used to spill the whole table — its kept endpoint vanished from the
/// snapshot and retired — with no growth-omission record. It must route
/// to the refused-growth retry like the leading table: the kept
/// endpoint stays, the two new ones are refused with an explicit
/// omission, and nothing is double-counted as spill.
#[test]
fn a_non_leading_tables_growth_refuses_explicitly_and_keeps_its_kept_endpoint() {
    use crate::discovery::scan::{ScannedEntry, ScannedTable};

    let existing = PinnedObjectId(10);
    let filler = PinnedObjectId(12);
    let key = scanned_key(existing);
    // Two kept endpoints plus filler to one slot short of the ceiling.
    let mut slots = vec![
        exact_slot(0, existing, 0, 0, vec![ModuleId(0)]),
        exact_slot(1, existing, 8, 0, vec![ModuleId(0)]),
    ];
    slots.extend((0..MAX_SLOTS - 3).map(|index| {
        exact_slot(
            2 + index,
            filler,
            0x2000 + u64::from(index) * 8,
            0,
            vec![ModuleId(1)],
        )
    }));
    let mut plan = exact_plan(
        slots,
        vec![exact_module(0, existing), exact_module(1, filler)],
    );

    // The regrown scan: equal heuristic evidence keeps discovery order,
    // so T1 (one kept endpoint) sorts first and T2 (one kept endpoint
    // plus two new ones) is the non-leading table whose growth does not
    // fit the one free slot.
    let table = |address: u64, file_offset: u64, offsets: &[u64]| ScannedTable {
        version: (2, 40),
        walk: "full",
        entries: offsets
            .iter()
            .map(|offset| ScannedEntry {
                name: "C_Sign",
                object: key,
                object_path: "/proc/self/fd/10".into(),
                file_offset: *offset,
            })
            .collect(),
        null_entries: vec![],
        unpinned: vec![],
        address,
        file_offset: Some(file_offset),
        live_return: false,
        manifest_supported: false,
        extension_impossible: false,
    };
    let mut grown = scanned_with(key, "/proc/self/fd/10", []);
    grown.scanned.tables = vec![
        table(0x7000, 0x0000, &[0]),
        table(0x7100, 0x1000, &[8, 0x10000, 0x10008]),
    ];
    grown.entry_objects = vec![vec![existing], vec![existing; 3]];
    grown.forward_verified = vec![vec![false], vec![false; 3]];
    let filler_scan = scanned_with(
        scanned_key(filler),
        "/proc/self/fd/12",
        (0..MAX_SLOTS - 3).map(|index| 0x2000 + u64::from(index) * 8),
    );

    let rebuilt = plan.rebuild_from_sources(&[grown, filler_scan], &[], &PinnedObjects::empty());

    assert_eq!(rebuilt.modules_skipped.len(), 1);
    assert_eq!(
        rebuilt.modules_skipped[0].subject, "/proc/self/fd/10",
        "the omission names the grown module"
    );
    assert!(
        rebuilt.modules_skipped[0]
            .reason
            .starts_with("admitted module needs 2 more;"),
        "{:?}",
        rebuilt.modules_skipped[0]
    );
    assert!(
        rebuilt.modules_skipped[0]
            .reason
            .contains("2 endpoints not attached; kept its 2 attached endpoints"),
        "{:?}",
        rebuilt.modules_skipped[0]
    );
    assert_eq!(
        rebuilt.uncorroborated_candidates, 0,
        "the refused growth is omitted, never also spilled"
    );
    let kept: Vec<u64> = rebuilt
        .slots
        .iter()
        .filter(|slot| slot.object == existing)
        .map(|slot| slot.file_offset)
        .collect();
    assert_eq!(kept, [0, 8], "both kept endpoints stay slotted");

    let delta = plan.extend_exact(rebuilt).unwrap();

    assert!(
        delta.retire.is_empty(),
        "{} kept endpoints retired",
        delta.retire.len()
    );
    assert!(delta.new.is_empty());
    assert!(delta.replace.is_empty());
    assert_eq!(plan.active_slot_count(), MAX_SLOTS as usize - 1);
}

/// G-03 spill accounting (re-review): the kept-only retry must not
/// recount the first pass's spill. A leading empty table — entries all
/// unpinned during reconciliation — spills before the G1 refusal; the
/// retry sees it empty again and must count the one table exactly once,
/// alongside the growth omission, never twice.
#[test]
fn a_refused_growth_counts_a_leading_empty_table_once() {
    use crate::discovery::scan::{ScannedEntry, ScannedTable};

    let existing = PinnedObjectId(10);
    let filler = PinnedObjectId(12);
    let key = scanned_key(existing);
    // Two kept endpoints plus filler to one slot short of the ceiling.
    let mut slots = vec![
        exact_slot(0, existing, 0, 0, vec![ModuleId(0)]),
        exact_slot(1, existing, 8, 0, vec![ModuleId(0)]),
    ];
    slots.extend((0..MAX_SLOTS - 3).map(|index| {
        exact_slot(
            2 + index,
            filler,
            0x2000 + u64::from(index) * 8,
            0,
            vec![ModuleId(1)],
        )
    }));
    let mut plan = exact_plan(
        slots,
        vec![exact_module(0, existing), exact_module(1, filler)],
    );

    // Equal heuristic evidence keeps discovery order: the empty table
    // sorts first and spills, then T1 admits, then T2's growth refuses
    // like G1's.
    let table = |address: u64, file_offset: u64, offsets: &[u64]| ScannedTable {
        version: (2, 40),
        walk: "full",
        entries: offsets
            .iter()
            .map(|offset| ScannedEntry {
                name: "C_Sign",
                object: key,
                object_path: "/proc/self/fd/10".into(),
                file_offset: *offset,
            })
            .collect(),
        null_entries: vec![],
        unpinned: vec![],
        address,
        file_offset: Some(file_offset),
        live_return: false,
        manifest_supported: false,
        extension_impossible: false,
    };
    let mut grown = scanned_with(key, "/proc/self/fd/10", []);
    grown.scanned.tables = vec![
        table(0x6f00, 0x0f00, &[]),
        table(0x7000, 0x0000, &[0]),
        table(0x7100, 0x1000, &[8, 0x10000, 0x10008]),
    ];
    grown.entry_objects = vec![vec![existing; 0], vec![existing], vec![existing; 3]];
    grown.forward_verified = vec![vec![false; 0], vec![false], vec![false; 3]];
    let filler_scan = scanned_with(
        scanned_key(filler),
        "/proc/self/fd/12",
        (0..MAX_SLOTS - 3).map(|index| 0x2000 + u64::from(index) * 8),
    );

    let rebuilt = plan.rebuild_from_sources(&[grown, filler_scan], &[], &PinnedObjects::empty());

    assert_eq!(rebuilt.modules_skipped.len(), 1);
    assert!(
        rebuilt.modules_skipped[0]
            .reason
            .starts_with("admitted module needs 2 more;"),
        "{:?}",
        rebuilt.modules_skipped[0]
    );
    assert_eq!(
        rebuilt.uncorroborated_candidates, 1,
        "the one empty table spills exactly once, not once per admission pass"
    );
    let kept: Vec<u64> = rebuilt
        .slots
        .iter()
        .filter(|slot| slot.object == existing)
        .map(|slot| slot.file_offset)
        .collect();
    assert_eq!(kept, [0, 8], "both kept endpoints stay slotted");

    let delta = plan.extend_exact(rebuilt).unwrap();

    assert!(
        delta.retire.is_empty(),
        "{} kept endpoints retired",
        delta.retire.len()
    );
    assert!(delta.new.is_empty());
    assert!(delta.replace.is_empty());
    assert_eq!(plan.active_slot_count(), MAX_SLOTS as usize - 1);
}

/// G-03 spill accounting (#2): an earlier all-growth table's budget
/// spill sets `spent`, and a later kept-holding table then reaches the
/// skip branch. It must route to the refused-growth retry like a direct
/// budget failure — the kept endpoints stay, the growth is omitted
/// explicitly — and the earlier spill is counted exactly once.
#[test]
fn a_spent_budget_routes_a_later_kept_table_to_the_refused_growth_retry() {
    use crate::discovery::scan::{ScannedEntry, ScannedTable};

    let existing = PinnedObjectId(10);
    let filler = PinnedObjectId(12);
    let key = scanned_key(existing);
    // Two kept endpoints plus filler to one slot short of the ceiling.
    let mut slots = vec![
        exact_slot(0, existing, 0, 0, vec![ModuleId(0)]),
        exact_slot(1, existing, 8, 0, vec![ModuleId(0)]),
    ];
    slots.extend((0..MAX_SLOTS - 3).map(|index| {
        exact_slot(
            2 + index,
            filler,
            0x2000 + u64::from(index) * 8,
            0,
            vec![ModuleId(1)],
        )
    }));
    let mut plan = exact_plan(
        slots,
        vec![exact_module(0, existing), exact_module(1, filler)],
    );

    // Equal heuristic evidence keeps discovery order: the leading kept
    // table admits (its demand is zero, so the leading-table check
    // passes), the all-fresh table's two endpoints then do not fit the
    // one free slot, so it spills and spends the budget, and the kept
    // table reaches the skip branch instead of the budget check.
    let table = |address: u64, file_offset: u64, offsets: &[u64]| ScannedTable {
        version: (2, 40),
        walk: "full",
        entries: offsets
            .iter()
            .map(|offset| ScannedEntry {
                name: "C_Sign",
                object: key,
                object_path: "/proc/self/fd/10".into(),
                file_offset: *offset,
            })
            .collect(),
        null_entries: vec![],
        unpinned: vec![],
        address,
        file_offset: Some(file_offset),
        live_return: false,
        manifest_supported: false,
        extension_impossible: false,
    };
    let mut grown = scanned_with(key, "/proc/self/fd/10", []);
    grown.scanned.tables = vec![
        table(0x7000, 0x0000, &[0]),
        table(0x7100, 0x1000, &[0x10000, 0x10008]),
        table(0x7200, 0x2000, &[8, 0x10010]),
    ];
    grown.entry_objects = vec![vec![existing], vec![existing; 2], vec![existing; 2]];
    grown.forward_verified = vec![vec![false], vec![false; 2], vec![false; 2]];
    let filler_scan = scanned_with(
        scanned_key(filler),
        "/proc/self/fd/12",
        (0..MAX_SLOTS - 3).map(|index| 0x2000 + u64::from(index) * 8),
    );

    let rebuilt = plan.rebuild_from_sources(&[grown, filler_scan], &[], &PinnedObjects::empty());

    assert_eq!(rebuilt.modules_skipped.len(), 1);
    assert!(
        rebuilt.modules_skipped[0]
            .reason
            .starts_with("admitted module needs 1 more;"),
        "{:?}",
        rebuilt.modules_skipped[0]
    );
    assert!(
        rebuilt.modules_skipped[0]
            .reason
            .contains("1 endpoint not attached; kept its 2 attached endpoints"),
        "{:?}",
        rebuilt.modules_skipped[0]
    );
    assert_eq!(
        rebuilt.uncorroborated_candidates, 1,
        "the earlier all-growth spill counts exactly once"
    );
    let kept: Vec<u64> = rebuilt
        .slots
        .iter()
        .filter(|slot| slot.object == existing)
        .map(|slot| slot.file_offset)
        .collect();
    assert_eq!(kept, [0, 8], "both kept endpoints stay slotted");

    let delta = plan.extend_exact(rebuilt).unwrap();

    assert!(
        delta.retire.is_empty(),
        "{} kept endpoints retired",
        delta.retire.len()
    );
    assert!(delta.new.is_empty());
    assert!(delta.replace.is_empty());
    assert_eq!(plan.active_slot_count(), MAX_SLOTS as usize - 1);
}

/// G-03 spill accounting (#3): a kept-holding table past the remaining
/// budget must route to the refused-growth retry, not spill silently. The
/// kept endpoint stays, the table's fresh endpoint is omitted explicitly,
/// and the three other tables spill counted exactly once each. (A fifth
/// heuristic table would make the object a closure array, decided whole;
/// the budget, not the cap, is the frontier here.)
#[test]
fn a_kept_table_past_the_budget_routes_to_the_refused_growth_retry() {
    use crate::discovery::scan::{ScannedEntry, ScannedTable};

    let existing = PinnedObjectId(10);
    let filler = PinnedObjectId(12);
    let key = scanned_key(existing);
    // One kept endpoint plus filler to two slots short of the ceiling:
    // the first two new tables fit, the kept-holding third does not.
    let mut slots = vec![exact_slot(0, existing, 0, 0, vec![ModuleId(0)])];
    slots.extend((0..MAX_SLOTS - 3).map(|index| {
        exact_slot(
            1 + index,
            filler,
            0x2000 + u64::from(index) * 8,
            0,
            vec![ModuleId(1)],
        )
    }));
    let mut plan = exact_plan(
        slots,
        vec![exact_module(0, existing), exact_module(1, filler)],
    );

    // Equal heuristic evidence keeps discovery order: the first two new
    // tables admit, and the third — holding the kept endpoint — reaches
    // the budget branch with nothing left to spend.
    let table = |address: u64, file_offset: u64, offsets: &[u64]| ScannedTable {
        version: (2, 40),
        walk: "full",
        entries: offsets
            .iter()
            .map(|offset| ScannedEntry {
                name: "C_Sign",
                object: key,
                object_path: "/proc/self/fd/10".into(),
                file_offset: *offset,
            })
            .collect(),
        null_entries: vec![],
        unpinned: vec![],
        address,
        file_offset: Some(file_offset),
        live_return: false,
        manifest_supported: false,
        extension_impossible: false,
    };
    let mut grown = scanned_with(key, "/proc/self/fd/10", []);
    grown.scanned.tables = vec![
        table(0x7000, 0x0000, &[0x10000]),
        table(0x7100, 0x1000, &[0x10008]),
        table(0x7200, 0x2000, &[0, 0x10020]),
        table(0x7300, 0x3000, &[0x10010]),
    ];
    grown.entry_objects = vec![
        vec![existing],
        vec![existing],
        vec![existing; 2],
        vec![existing],
    ];
    grown.forward_verified = vec![vec![false], vec![false], vec![false; 2], vec![false]];
    let filler_scan = scanned_with(
        scanned_key(filler),
        "/proc/self/fd/12",
        (0..MAX_SLOTS - 3).map(|index| 0x2000 + u64::from(index) * 8),
    );

    let rebuilt = plan.rebuild_from_sources(&[grown, filler_scan], &[], &PinnedObjects::empty());

    assert_eq!(
        MAX_TABLES_PER_OBJECT, 4,
        "this test fills exactly the per-object cap"
    );
    assert_eq!(rebuilt.modules_skipped.len(), 1);
    assert!(
        rebuilt.modules_skipped[0]
            .reason
            .starts_with("admitted module needs 1 more;"),
        "{:?}",
        rebuilt.modules_skipped[0]
    );
    assert!(
        rebuilt.modules_skipped[0]
            .reason
            .contains("1 endpoint not attached; kept its 1 attached endpoint"),
        "{:?}",
        rebuilt.modules_skipped[0]
    );
    assert_eq!(
        rebuilt.uncorroborated_candidates, 3,
        "the three other tables spill exactly once each"
    );
    let kept: Vec<u64> = rebuilt
        .slots
        .iter()
        .filter(|slot| slot.object == existing)
        .map(|slot| slot.file_offset)
        .collect();
    assert_eq!(kept, [0], "the kept endpoint stays slotted");

    let delta = plan.extend_exact(rebuilt).unwrap();

    assert!(
        delta.retire.is_empty(),
        "{} kept endpoints retired",
        delta.retire.len()
    );
    assert!(delta.new.is_empty());
    assert!(delta.replace.is_empty());
    assert_eq!(plan.active_slot_count(), MAX_SLOTS as usize - 2);
}

/// C1: an unchanged provider whose five heuristic tables share the same
/// attached endpoints must not record a growth refusal. Five tables are
/// a closure array, decided whole: with zero fresh demand the union fits,
/// no omission is recorded, every endpoint stays attached, and the
/// snapshot stays COMPLETE (`modules_skipped` empty).
#[test]
fn an_unchanged_provider_past_the_heuristic_cap_records_no_refusal() {
    use crate::discovery::scan::{ScannedEntry, ScannedTable};

    let existing = PinnedObjectId(10);
    let filler = PinnedObjectId(12);
    let key = scanned_key(existing);
    // Two kept endpoints plus a little filler: every endpoint is already
    // attached, so the refresh carries zero fresh demand and budget can
    // never refuse.
    let mut slots = vec![
        exact_slot(0, existing, 0, 0, vec![ModuleId(0)]),
        exact_slot(1, existing, 8, 0, vec![ModuleId(0)]),
    ];
    slots.extend((0..10u32).map(|index| {
        exact_slot(
            2 + index,
            filler,
            0x2000 + u64::from(index) * 8,
            0,
            vec![ModuleId(1)],
        )
    }));
    let mut plan = exact_plan(
        slots,
        vec![exact_module(0, existing), exact_module(1, filler)],
    );

    // Equal heuristic evidence keeps discovery order; all five tables
    // list the same two attached endpoints, so the whole union carries
    // zero fresh demand and admits.
    let table = |address: u64, file_offset: u64| ScannedTable {
        version: (2, 40),
        walk: "full",
        entries: [0, 8]
            .iter()
            .map(|offset| ScannedEntry {
                name: "C_Sign",
                object: key,
                object_path: "/proc/self/fd/10".into(),
                file_offset: *offset,
            })
            .collect(),
        null_entries: vec![],
        unpinned: vec![],
        address,
        file_offset: Some(file_offset),
        live_return: false,
        manifest_supported: false,
        extension_impossible: false,
    };
    let mut unchanged = scanned_with(key, "/proc/self/fd/10", []);
    unchanged.scanned.tables = vec![
        table(0x7000, 0x0000),
        table(0x7100, 0x1000),
        table(0x7200, 0x2000),
        table(0x7300, 0x3000),
        table(0x7400, 0x4000),
    ];
    unchanged.entry_objects = vec![vec![existing; 2]; 5];
    unchanged.forward_verified = vec![vec![false; 2]; 5];
    let filler_scan = scanned_with(
        scanned_key(filler),
        "/proc/self/fd/12",
        (0..10u32).map(|index| 0x2000 + u64::from(index) * 8),
    );

    let rebuilt =
        plan.rebuild_from_sources(&[unchanged, filler_scan], &[], &PinnedObjects::empty());

    assert_eq!(
        MAX_TABLES_PER_OBJECT, 4,
        "this test overflows the per-object cap by exactly one table"
    );
    assert!(
        rebuilt.modules_skipped.is_empty(),
        "no refused demand, so no refusal: {:?}",
        rebuilt.modules_skipped
    );
    assert_eq!(
        rebuilt.uncorroborated_candidates, 0,
        "the whole union admits, it does not spill"
    );
    let kept: Vec<u64> = rebuilt
        .slots
        .iter()
        .filter(|slot| slot.object == existing)
        .map(|slot| slot.file_offset)
        .collect();
    assert_eq!(kept, [0, 8], "both kept endpoints stay slotted");

    let delta = plan.extend_exact(rebuilt).unwrap();

    assert!(
        delta.retire.is_empty(),
        "{} kept endpoints retired",
        delta.retire.len()
    );
    assert!(delta.new.is_empty());
    assert!(delta.replace.is_empty());
    assert_eq!(plan.active_slot_count(), 12);
}

/// D1: a zero-demand kept table in a whole-decided family must be
/// preserved without a refusal. The provider owns four attached
/// endpoints; the refresh adds an earlier alias table, so five distinct
/// single-endpoint heuristic tables ([0], [0], [8], [16], [24]) are a
/// closure array, decided whole. The fifth holds kept 24 with zero fresh
/// demand: the whole union fits, so nothing spills — and with empty
/// total demand no omission is recorded (COMPLETE intact).
#[test]
fn a_zero_demand_kept_table_past_the_cap_is_preserved_without_a_refusal() {
    use crate::discovery::scan::{ScannedEntry, ScannedTable};

    let existing = PinnedObjectId(10);
    let filler = PinnedObjectId(12);
    let key = scanned_key(existing);
    // Four kept endpoints plus a little filler: every endpoint is
    // already attached, so the refresh carries zero fresh demand and
    // budget can never refuse — only the per-object cap can bite.
    let mut slots = vec![
        exact_slot(0, existing, 0, 0, vec![ModuleId(0)]),
        exact_slot(1, existing, 8, 0, vec![ModuleId(0)]),
        exact_slot(2, existing, 16, 0, vec![ModuleId(0)]),
        exact_slot(3, existing, 24, 0, vec![ModuleId(0)]),
    ];
    slots.extend((0..10u32).map(|index| {
        exact_slot(
            4 + index,
            filler,
            0x2000 + u64::from(index) * 8,
            0,
            vec![ModuleId(1)],
        )
    }));
    let mut plan = exact_plan(
        slots,
        vec![exact_module(0, existing), exact_module(1, filler)],
    );

    // Equal heuristic evidence keeps discovery order; every table holds
    // only kept endpoints, so the whole union carries zero fresh demand
    // and admits.
    let table = |address: u64, file_offset: u64, offsets: &[u64]| ScannedTable {
        version: (2, 40),
        walk: "full",
        entries: offsets
            .iter()
            .map(|offset| ScannedEntry {
                name: "C_Sign",
                object: key,
                object_path: "/proc/self/fd/10".into(),
                file_offset: *offset,
            })
            .collect(),
        null_entries: vec![],
        unpinned: vec![],
        address,
        file_offset: Some(file_offset),
        live_return: false,
        manifest_supported: false,
        extension_impossible: false,
    };
    let mut refreshed = scanned_with(key, "/proc/self/fd/10", []);
    refreshed.scanned.tables = vec![
        table(0x7000, 0x0000, &[0]),
        table(0x7100, 0x1000, &[0]),
        table(0x7200, 0x2000, &[8]),
        table(0x7300, 0x3000, &[16]),
        table(0x7400, 0x4000, &[24]),
    ];
    refreshed.entry_objects = vec![vec![existing]; 5];
    refreshed.forward_verified = vec![vec![false]; 5];
    let filler_scan = scanned_with(
        scanned_key(filler),
        "/proc/self/fd/12",
        (0..10u32).map(|index| 0x2000 + u64::from(index) * 8),
    );

    let rebuilt =
        plan.rebuild_from_sources(&[refreshed, filler_scan], &[], &PinnedObjects::empty());

    assert_eq!(
        MAX_TABLES_PER_OBJECT, 4,
        "this test overflows the per-object cap by exactly one table"
    );
    assert!(
        rebuilt.modules_skipped.is_empty(),
        "empty total demand, so no refusal: {:?}",
        rebuilt.modules_skipped
    );
    let kept: Vec<u64> = rebuilt
        .slots
        .iter()
        .filter(|slot| slot.object == existing)
        .map(|slot| slot.file_offset)
        .collect();
    assert_eq!(kept, [0, 8, 16, 24], "every kept endpoint stays slotted");
    assert_eq!(
        rebuilt.uncorroborated_candidates, 0,
        "the whole union admits, nothing spills"
    );

    let delta = plan.extend_exact(rebuilt).unwrap();

    assert!(
        delta.retire.is_empty(),
        "{} kept endpoints retired",
        delta.retire.len()
    );
    assert!(delta.new.is_empty());
    assert!(delta.replace.is_empty());
    assert_eq!(plan.active_slot_count(), 14);
}

/// A provider that changed as well as grew: it no longer lists some
/// endpoints it had, and its growth does not fit. The dropped endpoints
/// retire exactly as before G-03, the ones it still lists stay attached,
/// and the growth is omitted: the provider is partially covered.
#[test]
fn a_changed_provider_whose_growth_is_refused_retires_only_what_it_dropped() {
    let existing = PinnedObjectId(10);
    let (mut plan, _) = grown_provider(existing, "/proc/self/fd/10", MAX_SLOTS - 1, 0);
    let still_listed = MAX_SLOTS - 11;
    let changed = scanned_with(
        scanned_key(existing),
        "/proc/self/fd/10",
        (0..still_listed)
            .map(|index| u64::from(index) * 8)
            .chain([u64::from(MAX_SLOTS) * 8, u64::from(MAX_SLOTS + 1) * 8]),
    );
    let allocated = plan.slots.len();

    let rebuilt = plan.rebuild_from_sources(&[changed], &[], &PinnedObjects::empty());

    assert_eq!(rebuilt.slots.len(), still_listed as usize);
    assert_eq!(rebuilt.modules_skipped.len(), 1);
    let omission = &rebuilt.modules_skipped[0];
    assert!(is_growth_omission(&omission.reason), "{omission:?}");
    assert!(
        omission.reason.starts_with("admitted module needs 2 more;"),
        "{omission:?}"
    );
    assert!(
        omission
            .reason
            .contains(&format!("kept its {still_listed} attached endpoints")),
        "{omission:?}"
    );

    let delta = plan.extend_exact(rebuilt).unwrap();

    assert!(delta.new.is_empty() && delta.replace.is_empty());
    assert_eq!(
        delta
            .retire
            .iter()
            .map(|slot| slot.index)
            .collect::<Vec<_>>(),
        (still_listed..MAX_SLOTS - 1).collect::<Vec<_>>(),
        "only the dropped endpoints retire"
    );
    assert!((0..still_listed).all(|slot| plan.is_active(slot)));
    assert_eq!(plan.active_slot_count(), still_listed as usize);
    assert_eq!(plan.slots.len(), allocated, "nothing is allocated");
    assert_eq!(plan.modules_skipped.len(), 1);
}

/// A provider whose sources list none of the endpoints it had is handled
/// exactly as before G-03: refused whole when its listing does not fit,
/// admitted on that listing when it does — its old endpoints retire
/// either way. It is never admitted on no endpoint behind a growth record.
#[test]
fn a_provider_that_lists_none_of_its_endpoints_is_handled_as_before() {
    let existing = PinnedObjectId(10);
    let path = "/proc/self/fd/10";
    let admitted = MAX_SLOTS - 1;
    let beyond = |count: u32| (admitted..admitted + count).map(|index| u64::from(index) * 8);

    let (mut plan, _) = grown_provider(existing, path, admitted, 0);
    let rebuilt = plan.rebuild_from_sources(
        &[scanned_with(scanned_key(existing), path, beyond(2))],
        &[],
        &PinnedObjects::empty(),
    );
    assert!(
        rebuilt.modules.is_empty(),
        "refused whole, never admitted on no endpoint: {:?}",
        rebuilt.modules_skipped
    );
    assert!(rebuilt.slots.is_empty());
    assert_eq!(
        rebuilt.modules_skipped,
        [Skipped {
            subject: path.into(),
            reason: format!(
                "module needs 2 more; only {MAX_SLOTS} attach slots are available; \
                     {admitted} are in use ({admitted} active, 0 retired) - refusing to attach \
                     a prefix; to capture one provider, name it with --module <path>; to free \
                     slots, exclude an unneeded module with --exclude-module <name>"
            ),
        }]
    );
    let delta = plan.extend_exact(rebuilt).unwrap();
    assert_eq!(delta.retire.len(), admitted as usize);
    assert!(delta.new.is_empty());
    assert_eq!(plan.active_slot_count(), 0);

    let (mut plan, _) = grown_provider(existing, path, admitted, 0);
    let rebuilt = plan.rebuild_from_sources(
        &[scanned_with(scanned_key(existing), path, beyond(1))],
        &[],
        &PinnedObjects::empty(),
    );
    assert!(rebuilt.modules_skipped.is_empty());
    assert_eq!(rebuilt.slots.len(), 1);
    let delta = plan.extend_exact(rebuilt).unwrap();
    assert_eq!(delta.retire.len(), admitted as usize);
    assert_eq!(delta.new.len(), 1);
    assert_eq!(delta.new[0].index, admitted);
    assert_eq!(plan.active_slot_count(), 1);
}

/// The published-union refusal rather than the strongest table's: the
/// admitted provider's strongest table is the one it has attached, and
/// its new published table does not fit. The attached table stays and
/// the new one is omitted, never spilled.
#[test]
fn a_published_union_refusal_keeps_the_admitted_table() {
    use crate::discovery::scan::{ScannedEntry, ScannedTable, order_tables_by_evidence};

    let existing = PinnedObjectId(10);
    let key = scanned_key(existing);
    // The provider was admitted from its one published table.
    let mut admitted = scanned_with(
        key,
        "/proc/self/fd/10",
        (0..MAX_SLOTS - 4).map(|index| u64::from(index) * 8),
    );
    admitted.scanned.tables[0].live_return = true;
    let mut plan = build_from_test_sources(std::slice::from_ref(&admitted), &[]);
    assert_eq!(plan.slots.len(), MAX_SLOTS as usize - 4);
    // A published scan table authorizes names, never semantics: its
    // slots are count-only, like an unlinked table's.
    assert!(plan.slots.iter().all(|slot| slot.names == ["C_Sign"]
        && slot.descriptor_index == 0
        && !slot.semantic_authorized));
    let mut grown = admitted;
    grown.scanned.tables.push(ScannedTable {
        version: (3, 0),
        walk: "full",
        entries: (0..8u64)
            .map(|index| ScannedEntry {
                name: "C_Sign",
                object: key,
                object_path: "/proc/self/fd/10".into(),
                file_offset: 0x10000 + index * 8,
            })
            .collect(),
        null_entries: vec![],
        unpinned: vec![],
        address: 0x9000,
        file_offset: Some(0x9000),
        live_return: true,
        manifest_supported: false,
        extension_impossible: false,
    });
    grown.entry_objects.push(vec![existing; 8]);
    grown.forward_verified.push(vec![false; 8]);
    // Equal published evidence keeps discovery order: the attached table
    // stays the strongest, so its demand is zero and only the published
    // union can refuse.
    assert_eq!(
        order_tables_by_evidence(
            &grown.scanned.tables,
            &grown.scanned.interfaces,
            &[],
            &[],
            &ObjectExports::NONE,
        ),
        [0, 1]
    );
    let before = plan.clone();

    let rebuilt = plan.rebuild_from_sources(&[grown], &[], &PinnedObjects::empty());

    assert_eq!(rebuilt.slots.len(), MAX_SLOTS as usize - 4);
    assert_eq!(rebuilt.uncorroborated_candidates, 0);
    assert_eq!(rebuilt.modules_skipped.len(), 1);
    let omission = &rebuilt.modules_skipped[0];
    assert!(
        omission.reason.starts_with("admitted module needs 8 more;"),
        "{omission:?}"
    );
    assert!(
        omission
            .reason
            .contains(&format!("kept its {} attached endpoints", MAX_SLOTS - 4)),
        "{omission:?}"
    );
    let delta = plan.extend_exact(rebuilt).unwrap();
    assert!(delta.new.is_empty() && delta.replace.is_empty() && delta.retire.is_empty());
    assert_eq!(plan.slots, before.slots);
}

/// One object mapped by two processes: its growth is seen through both
/// views, yet it is one module, omitted once, and its kept endpoints are
/// counted once.
#[test]
fn a_growth_seen_through_two_views_is_omitted_once() {
    let existing = PinnedObjectId(10);
    let (mut plan, grown) = grown_provider(existing, "/proc/self/fd/10", MAX_SLOTS - 1, 2);
    let mut other_view = grown.clone();
    other_view.scanned.view = ProcessViewId(1);
    let before = plan.clone();

    let rebuilt = plan.rebuild_from_sources(&[grown, other_view], &[], &PinnedObjects::empty());

    assert_eq!(rebuilt.modules.len(), 1);
    assert_eq!(rebuilt.slots.len(), MAX_SLOTS as usize - 1);
    assert_eq!(rebuilt.modules_skipped.len(), 1);
    assert_eq!(rebuilt.refused_modules().count(), 1);
    let omission = &rebuilt.modules_skipped[0];
    assert!(
        omission.reason.starts_with("admitted module needs 2 more;"),
        "{omission:?}"
    );
    assert!(
        omission
            .reason
            .contains(&format!("kept its {} attached endpoints", MAX_SLOTS - 1)),
        "{omission:?}"
    );
    let delta = plan.extend_exact(rebuilt).unwrap();
    assert!(delta.new.is_empty() && delta.replace.is_empty() && delta.retire.is_empty());
    assert_eq!(plan.slots, before.slots);
}

/// A manifest's targets are fixed at startup, so a manifest module never
/// gains targets mid-capture. Its demand can still rise: an endpoint
/// deactivated by a failed replacement or group reattach needs a fresh
/// slot when the next rebuild lists it again. With no slot left, that
/// re-admission is refused and the module keeps every other endpoint
/// instead of losing all of them.
#[test]
fn a_manifest_module_that_cannot_readmit_a_deactivated_endpoint_keeps_the_rest() {
    let manifest = manifest_with(
        (0..u64::from(MAX_SLOTS))
            .map(|index| resolved("C_Sign", index * 8))
            .collect(),
    );
    let mut plan = build_from_test_sources(&[], std::slice::from_ref(&manifest));
    assert_eq!(plan.slots.len(), MAX_SLOTS as usize);
    plan.deactivate(5);
    let before = plan.clone();

    let rebuilt = plan.rebuild_from_sources_with(
        &[],
        std::slice::from_ref(&manifest),
        &[],
        |key, _| u32::try_from(key.inode).ok().map(PinnedObjectId),
        |_, _| true,
        None,
        false,
        AdmissionPolicy::detailed(),
        false,
    );

    assert_eq!(rebuilt.slots.len(), MAX_SLOTS as usize - 1);
    assert_eq!(rebuilt.modules_skipped.len(), 1);
    let omission = &rebuilt.modules_skipped[0];
    assert_eq!(omission.subject, "/opt/p11.so");
    assert!(
        omission.reason.starts_with("admitted module needs 1 more;"),
        "{omission:?}"
    );
    // The re-admitted endpoint is not called new.
    assert!(
        omission.reason.contains(&format!(
            "- 1 endpoint not attached; kept its {} attached endpoints",
            MAX_SLOTS - 1
        )),
        "{omission:?}"
    );
    assert!(
        omission
            .reason
            .ends_with("exclude an unneeded module with --exclude-module <name>"),
        "omissions name the remedy: {omission:?}"
    );

    let delta = plan.extend_exact(rebuilt).unwrap();

    assert!(delta.new.is_empty());
    assert!(delta.replace.is_empty());
    assert!(
        delta.retire.is_empty(),
        "{} manifest endpoints retired",
        delta.retire.len()
    );
    assert_eq!(plan.slots, before.slots);
    assert!(!plan.is_active(5));
    assert_eq!(plan.active_slot_count(), MAX_SLOTS as usize - 1);
}

/// An endpoint the grown provider shares with another provider keeps
/// both owners, and an endpoint only the other provider owns is not
/// claimed by the refused growth: kept endpoints keep their current
/// ownership, whole.
#[test]
fn a_grown_provider_keeps_the_current_owners_of_its_shared_endpoints() {
    use crate::discovery::scan::ScannedEntry;

    let grown_object = PinnedObjectId(10);
    let other_object = PinnedObjectId(11);
    let other_offset = 0x100;
    let mut slots = vec![exact_slot(
        0,
        grown_object,
        0,
        0,
        vec![ModuleId(0), ModuleId(1)],
    )];
    slots.extend((1..MAX_SLOTS - 2).map(|index| {
        exact_slot(
            index,
            grown_object,
            u64::from(index) * 8,
            0,
            vec![ModuleId(0)],
        )
    }));
    slots.push(exact_slot(
        MAX_SLOTS - 2,
        other_object,
        other_offset,
        0,
        vec![ModuleId(1)],
    ));
    let mut plan = exact_plan(
        slots,
        vec![exact_module(0, grown_object), exact_module(1, other_object)],
    );
    assert_eq!(plan.module_ambiguous, 1);
    let before = plan.clone();

    // The grown provider lists every endpoint it has, two new ones, and
    // a new claim on the other provider's own endpoint.
    let mut grown = scanned_with(
        scanned_key(grown_object),
        "/proc/self/fd/10",
        (0..MAX_SLOTS - 2)
            .map(|index| u64::from(index) * 8)
            .chain([u64::from(MAX_SLOTS) * 8, u64::from(MAX_SLOTS + 1) * 8]),
    );
    grown.scanned.tables[0].entries.push(ScannedEntry {
        name: "C_Sign",
        object: scanned_key(other_object),
        object_path: "/proc/self/fd/11".into(),
        file_offset: other_offset,
    });
    grown.entry_objects[0].push(other_object);
    grown.forward_verified[0].push(false);
    // The other provider still forwards into the shared endpoint.
    let mut other = scanned_with(
        scanned_key(other_object),
        "/proc/self/fd/11",
        [other_offset],
    );
    other.scanned.tables[0].entries.push(ScannedEntry {
        name: "C_Sign",
        object: scanned_key(grown_object),
        object_path: "/proc/self/fd/10".into(),
        file_offset: 0,
    });
    other.entry_objects[0].push(grown_object);
    other.forward_verified[0].push(false);

    let rebuilt = plan.rebuild_from_sources(&[grown, other], &[], &PinnedObjects::empty());
    assert_eq!(rebuilt.modules_skipped.len(), 1);
    assert_eq!(rebuilt.modules_skipped[0].subject, "/proc/self/fd/10");
    let delta = plan.extend_exact(rebuilt).unwrap();

    assert!(delta.retire.is_empty(), "{} retired", delta.retire.len());
    assert!(delta.replace.is_empty());
    assert!(delta.new.is_empty());
    assert_eq!(plan.slots, before.slots, "every owner set is unchanged");
    assert_eq!(plan.slots[0].module_ids, [ModuleId(0), ModuleId(1)]);
    assert_eq!(
        plan.active_module_of_slot(MAX_SLOTS - 2),
        Some(ModuleId(1)),
        "the refused growth does not claim the other provider's endpoint"
    );
    assert_eq!(plan.module_ambiguous, 1);
    assert_eq!(plan.active_slot_count(), MAX_SLOTS as usize - 1);
}

#[test]
fn a_rejected_shared_claimant_cannot_downgrade_an_accepted_slot() {
    let accepted = PinnedObjectId(1);
    let rejected = PinnedObjectId(2);
    let descriptor = crate::kinds::function_id("C_Sign").unwrap() + 1;
    let mut plan = exact_plan(
        (0..MAX_SLOTS - 1)
            .map(|index| {
                exact_slot(
                    index,
                    accepted,
                    u64::from(index) * 8,
                    descriptor,
                    vec![ModuleId(0)],
                )
            })
            .collect(),
        vec![exact_module(0, accepted)],
    );
    let rebuilt = merge(
        vec![
            discovered_for_capacity(accepted, "/opt/accepted.so", [(accepted, 0)]),
            discovered_for_capacity(
                rejected,
                "/opt/rejected.so",
                [(accepted, 0), (rejected, 0x1000), (rejected, 0x1008)],
            ),
        ],
        0,
        "absent".into(),
        &BTreeMap::new(),
        ExistingAllocation {
            slots: plan.slots.len(),
            active: &plan.slot_by_key,
            revivable: &plan.revivable,
            retired_keys: &plan.retired_keys,
            retired_slots: &plan.retired_slots,
            prior_slots: &plan.slots,
            prior_identities: &plan.object_identities,
            owned: &plan.active_keys_by_owner(),
            first_plan: Some(&plan.first_plan_objects),
            first_plan_had_provider: plan.first_plan_had_provider,
        },
        false,
        AdmissionPolicy::detailed(),
        AdmissionScope::Named,
        false,
    );

    assert_eq!(rebuilt.modules.len(), 1);
    assert_eq!(rebuilt.modules[0].object, accepted);
    assert_eq!(rebuilt.modules_skipped.len(), 1);
    assert_eq!(rebuilt.modules_skipped[0].subject, "/opt/rejected.so");
    assert_eq!(rebuilt.slots.len(), 1);
    assert_eq!(rebuilt.slots[0].descriptor_index, descriptor);
    assert!(!rebuilt.slots[0].semantic_ambiguous);
    assert_eq!(rebuilt.slots[0].module_ids, [ModuleId(0)]);

    let delta = plan.extend_exact(rebuilt).unwrap();

    assert!(delta.replace.is_empty());
    assert_eq!(plan.slots[0].descriptor_index, descriptor);
    assert!(!plan.slots[0].semantic_ambiguous);
    assert_eq!(plan.slots[0].module_ids, [ModuleId(0)]);
}

#[test]
fn extend_exact_rejects_a_semantic_descriptor_without_an_owner() {
    let object = PinnedObjectId(1);
    let descriptor = crate::kinds::function_id("C_Sign").unwrap() + 1;
    let mut plan = exact_plan(
        vec![exact_slot(0, object, 0x10, descriptor, vec![ModuleId(0)])],
        vec![exact_module(0, object)],
    );
    let before = plan.clone();
    let rebuilt = exact_plan(
        vec![
            exact_slot(0, object, 0x10, descriptor, vec![ModuleId(0)]),
            exact_slot(1, object, 0x20, descriptor, vec![]),
        ],
        vec![exact_module(0, object)],
    );

    let error = plan.extend_exact(rebuilt).unwrap_err();

    assert!(
        error.contains("one unambiguous authorized owner"),
        "{error}"
    );
    assert_eq!(plan, before);
}

#[test]
fn extend_exact_keeps_a_manifest_only_getter_valid_when_its_scan_retires() {
    // A getter-only manifest's getter slot outliving its program's
    // scanned table keeps its live descriptor (count-only, so no probe
    // churn) and stays valid: the kept descriptor keeps its sole
    // authorized owner instead of becoming a descriptor without
    // authorization. Deterministic twin for the live pass-1 drop
    // (slot 3 C_GetFunctionList, descriptor 4, authorized false) seen
    // when a rescan transiently misses the scanned table and the
    // rebuild carries only the manifest getter.
    let object = PinnedObjectId(1);
    let descriptor = crate::kinds::function_id("C_GetFunctionList").unwrap() + 1;
    assert_eq!(
        crate::kinds::DESCRIPTORS[descriptor as usize],
        SlotSemantics::COUNT_ONLY,
        "the getter descriptor decodes nothing"
    );
    let getter_slot = |descriptor_index: u32, authorized: bool| Slot {
        index: 0,
        descriptor_index,
        object,
        object_path: "/proc/self/fd/1".into(),
        file_offset: 0x10,
        names: vec!["C_GetFunctionList".into()],
        aliased: false,
        semantics: crate::kinds::DESCRIPTORS[descriptor_index as usize],
        semantic_authorized: authorized,
        semantic_ambiguous: false,
        fork_safe: false,
        module_ids: vec![ModuleId(0)],
    };
    let mut scan_module = exact_module(0, object);
    scan_module.source = "scan";
    let mut plan = exact_plan(vec![getter_slot(descriptor, true)], vec![scan_module]);
    plan.validate_slot_index().unwrap();
    let manifest_module = exact_module(0, object);
    assert_eq!(manifest_module.source, "manifest");
    let rebuilt = exact_plan(vec![getter_slot(0, false)], vec![manifest_module]);
    rebuilt.validate_slot_index().unwrap();

    let delta = plan.extend_exact(rebuilt).unwrap();

    assert!(
        delta.new.is_empty() && delta.replace.is_empty() && delta.retire.is_empty(),
        "the kept getter spares its probe: {delta:?}"
    );
    assert_eq!(plan.slots[0].descriptor_index, descriptor);
    assert!(
        plan.slots[0].semantic_authorized,
        "the kept descriptor keeps its authorization: {:?}",
        plan.slots[0]
    );
    plan.validate_slot_index().unwrap();
}

#[test]
fn extend_exact_replaces_a_getter_claimed_by_a_rival_manifest_owner() {
    // Failure twin for the manifest-only getter carry above: the
    // rebuilt manifest getter names a rival owner (a different module
    // id for the same exact target), so the merge must take the
    // replace branch — the rival must not inherit the old
    // authorization. Same names, both count-only, scan retired: only
    // the owner gate refuses the carry. Driven through the production
    // stable-id entry so the rival id survives (plain `extend_exact`
    // would remap a same-object id onto the old owner).
    let object = PinnedObjectId(1);
    let descriptor = crate::kinds::function_id("C_GetFunctionList").unwrap() + 1;
    let getter_slot = |descriptor_index: u32, authorized: bool, owner: u32| Slot {
        index: 0,
        descriptor_index,
        object,
        object_path: "/proc/self/fd/1".into(),
        file_offset: 0x10,
        names: vec!["C_GetFunctionList".into()],
        aliased: false,
        semantics: crate::kinds::DESCRIPTORS[descriptor_index as usize],
        semantic_authorized: authorized,
        semantic_ambiguous: false,
        fork_safe: false,
        module_ids: vec![ModuleId(owner)],
    };
    let mut scan_module = exact_module(0, object);
    scan_module.source = "scan";
    let mut plan = exact_plan(vec![getter_slot(descriptor, true, 0)], vec![scan_module]);
    plan.validate_slot_index().unwrap();
    let rival_module = exact_module(1, object);
    assert_eq!(rival_module.source, "manifest");
    let rebuilt = exact_plan(vec![getter_slot(0, false, 1)], vec![rival_module]);
    rebuilt.validate_slot_index().unwrap();

    let delta = plan.extend_exact_with_stable_module_ids(rebuilt).unwrap();

    assert!(
        !delta.replace.is_empty(),
        "a rival owner must replace, never carry: {delta:?}"
    );
    assert!(
        delta.new.is_empty() && delta.retire.is_empty(),
        "pure replace, no churn elsewhere: {delta:?}"
    );
    assert_eq!(plan.slots[0].descriptor_index, 0);
    assert!(
        !plan.slots[0].semantic_authorized,
        "the rival must not inherit the old authorization: {:?}",
        plan.slots[0]
    );
    plan.validate_slot_index().unwrap();
}

#[test]
fn extend_exact_replaces_a_getter_whose_scan_still_contributes() {
    // Failure twin for the manifest-only getter carry: the rebuild
    // still carries a scan source for the same owner and name (a
    // rescan that still contributes, not a retired table), so the scan
    // is not retired and the merge must take the replace branch — no
    // authorization is carried. Same owner, same names, both
    // count-only: only the scan-retired gate refuses the carry.
    let object = PinnedObjectId(1);
    let descriptor = crate::kinds::function_id("C_GetFunctionList").unwrap() + 1;
    let getter_slot = |descriptor_index: u32, authorized: bool| Slot {
        index: 0,
        descriptor_index,
        object,
        object_path: "/proc/self/fd/1".into(),
        file_offset: 0x10,
        names: vec!["C_GetFunctionList".into()],
        aliased: false,
        semantics: crate::kinds::DESCRIPTORS[descriptor_index as usize],
        semantic_authorized: authorized,
        semantic_ambiguous: false,
        fork_safe: false,
        module_ids: vec![ModuleId(0)],
    };
    let mut scan_module = exact_module(0, object);
    scan_module.source = "scan";
    let mut plan = exact_plan(vec![getter_slot(descriptor, true)], vec![scan_module]);
    plan.validate_slot_index().unwrap();
    let mut rescan_module = exact_module(0, object);
    rescan_module.source = "scan";
    let rebuilt = exact_plan(vec![getter_slot(0, false)], vec![rescan_module]);
    rebuilt.validate_slot_index().unwrap();

    let delta = plan.extend_exact(rebuilt).unwrap();

    assert!(
        !delta.replace.is_empty(),
        "a still-contributing scan must replace, never carry: {delta:?}"
    );
    assert!(
        delta.new.is_empty() && delta.retire.is_empty(),
        "pure replace, no churn elsewhere: {delta:?}"
    );
    assert_eq!(plan.slots[0].descriptor_index, 0);
    assert!(
        !plan.slots[0].semantic_authorized,
        "the rescan must not inherit the old authorization: {:?}",
        plan.slots[0]
    );
    plan.validate_slot_index().unwrap();
}

#[test]
fn extend_exact_refuses_an_over_capacity_snapshot_without_a_prefix_mutation() {
    let object = PinnedObjectId(1);
    let descriptor = crate::kinds::function_id("C_Sign").unwrap() + 1;
    let slots = (0..MAX_SLOTS)
        .map(|index| {
            exact_slot(
                index,
                object,
                u64::from(index) * 8,
                descriptor,
                vec![ModuleId(0)],
            )
        })
        .collect();
    let mut plan = exact_plan(slots, vec![exact_module(0, object)]);
    let before = plan.clone();
    let rebuilt = exact_plan(
        (0..=MAX_SLOTS)
            .map(|index| {
                exact_slot(
                    index,
                    object,
                    u64::from(index) * 8,
                    descriptor,
                    vec![ModuleId(0)],
                )
            })
            .collect(),
        vec![exact_module(0, object)],
    );

    let error = plan.extend_exact(rebuilt).unwrap_err();

    assert!(error.contains(&MAX_SLOTS.to_string()), "{error}");
    assert_eq!(
        plan, before,
        "capacity failure must leave no attached prefix"
    );
}

#[test]
fn extend_exact_refuses_an_invalid_new_descriptor_without_mutating() {
    let object = PinnedObjectId(1);
    let descriptor = crate::kinds::function_id("C_Sign").unwrap() + 1;
    let mut plan = exact_plan(
        vec![exact_slot(0, object, 0x10, descriptor, vec![ModuleId(0)])],
        vec![exact_module(0, object)],
    );
    let before = plan.clone();
    let mut invalid = exact_slot(1, object, 0x20, descriptor, vec![ModuleId(0)]);
    invalid.descriptor_index = p11scope_ebpf_common::MAX_DESCRIPTORS;
    invalid.semantics = SlotSemantics::COUNT_ONLY;
    let rebuilt = exact_plan(
        vec![
            exact_slot(0, object, 0x10, descriptor, vec![ModuleId(0)]),
            invalid,
        ],
        vec![exact_module(0, object)],
    );

    let error = plan.extend_exact(rebuilt).unwrap_err();

    assert!(error.contains("descriptor"), "{error}");
    assert_eq!(plan, before);
}

#[test]
fn extend_exact_replaces_a_shared_target_with_count_only_and_retires_without_reuse() {
    let object = PinnedObjectId(1);
    let descriptor = crate::kinds::function_id("C_Sign").unwrap() + 1;
    let mut plan = exact_plan(
        vec![
            exact_slot(0, object, 0x10, descriptor, vec![ModuleId(0)]),
            exact_slot(1, object, 0x20, descriptor, vec![ModuleId(0)]),
        ],
        vec![exact_module(0, object)],
    );
    let rebuilt = exact_plan(
        vec![exact_slot(
            0,
            object,
            0x10,
            0,
            vec![ModuleId(0), ModuleId(1)],
        )],
        vec![exact_module(0, object), exact_module(1, PinnedObjectId(2))],
    );

    let delta = plan.extend_exact(rebuilt).unwrap();

    assert_eq!(delta.replace.len(), 1);
    assert_eq!(delta.replace[0].index, 0);
    assert_eq!(delta.replace[0].descriptor_index, 0);
    assert_eq!(delta.retire.len(), 1);
    assert_eq!(delta.retire[0].index, 1);
    assert!(plan.is_active(0));
    assert!(!plan.is_active(1));
    assert_eq!(plan.module_ambiguous, 1);

    let reappeared = exact_plan(
        vec![
            exact_slot(0, object, 0x10, 0, vec![ModuleId(0), ModuleId(1)]),
            exact_slot(1, object, 0x20, descriptor, vec![ModuleId(0)]),
        ],
        vec![exact_module(0, object), exact_module(1, PinnedObjectId(2))],
    );
    let unchanged = reappeared.clone();
    let delta = plan.extend_exact(reappeared).unwrap();
    assert_eq!(delta.new[0].index, 2, "retired slot 1 stays reserved");
    assert!(!plan.is_active(1));
    assert!(plan.is_active(2));

    let delta = plan.extend_exact(unchanged).unwrap();
    assert!(delta.new.is_empty());
    assert!(delta.replace.is_empty());
    assert!(delta.retire.is_empty());
}

fn counters_policy(endpoints: u64) -> AdmissionPolicy {
    AdmissionPolicy::counters(crate::capacity::CounterBudget::new(endpoints).unwrap())
}

fn counters_plan(slots: Vec<Slot>, modules: Vec<ModuleSummary>, endpoints: u64) -> AttachPlan {
    let mut plan = AttachPlan::from_slots_with_policy(slots, counters_policy(endpoints)).unwrap();
    plan.modules = modules;
    plan.entries_seen = plan.slots.len();
    plan
}

fn counter_history_plan(count: u32) -> AttachPlan {
    let object = PinnedObjectId(7);
    counters_plan(
        (0..count)
            .map(|index| {
                exact_slot(
                    index,
                    object,
                    0x10 + u64::from(index) * 0x10,
                    0,
                    vec![ModuleId(0)],
                )
            })
            .collect(),
        vec![exact_module(0, object)],
        8,
    )
}

#[test]
fn counter_consumed_history_prevents_tail_withdrawal() {
    let mut history = counter_history_plan(2);
    assert_eq!(history.counter_consumed_end(), 0);
    history.consume_counter_extent(0, 2).unwrap();
    history.deactivate(1);
    let consumed = history.clone();

    // Even a never-published rollback consumed its original ordinal.
    history.withdraw_unlinked_additions(1);
    assert_eq!(history, consumed, "consumed rollback holes stay allocated");

    let delta = history.extend_exact(counter_history_plan(2)).unwrap();
    assert_eq!(delta.new.len(), 1);
    assert_eq!(delta.new[0].index, 2, "the retry needs a fresh ordinal");
    assert_eq!(
        AttachKey::of(&delta.new[0]),
        AttachKey::of(&history.slots[1])
    );
    assert_eq!(history.slots[..2], consumed.slots);
    assert_eq!(history.counter_consumed_end(), 2);

    // A later planning-only cell still has the ordinary cleanup behavior.
    history.deactivate(2);
    history.withdraw_unlinked_additions(1);
    assert_eq!(history.slots, consumed.slots);
    assert_eq!(history.counter_consumed_end(), 2);
    let delta = history.extend_exact(counter_history_plan(2)).unwrap();
    assert_eq!(delta.new[0].index, 2);
    history.consume_counter_extent(2, 3).unwrap();
    assert_eq!(history.counter_consumed_end(), 3);
    assert!(!history.is_active(1) && history.is_active(2));
    assert!(history.validate_slot_index().is_ok());
}

#[test]
fn counter_consumed_history_prevents_tail_compaction() {
    let mut history = counter_history_plan(3);
    history.consume_counter_extent(0, 3).unwrap();
    history.extend_exact(counter_history_plan(5)).unwrap();
    for index in [1, 2, 3] {
        history.deactivate(index);
    }
    let prefix = history.slots[..3].to_vec();
    let fresh_key = AttachKey::of(&history.slots[4]);

    let mapping = history.excise_unlinked_tail_cells(1, &BTreeSet::from([1, 2, 3, 99]));
    assert_eq!(mapping, [0, 1, 2, u32::MAX, 3]);
    assert_eq!(history.slots[..3], prefix);
    assert_eq!(history.slots.len(), 4);
    assert_eq!(history.slots[3].index, 3);
    assert_eq!(AttachKey::of(&history.slots[3]), fresh_key);
    assert!(history.is_active(0) && history.is_active(3));
    assert!(!history.is_active(1) && !history.is_active(2));
    assert_eq!(history.counter_consumed_end(), 3);
    assert!(history.validate_slot_index().is_ok());

    history.consume_counter_extent(3, 4).unwrap();
    assert_eq!(history.counter_consumed_end(), 4);
    assert_eq!(history.slots[..3], prefix);
}

#[test]
fn counter_consumption_refuses_invalid_extents_without_mutation() {
    for policy in [AdmissionPolicy::detailed(), inventory_policy(8)] {
        let mut plan =
            AttachPlan::from_slots_with_policy(counter_history_plan(2).slots, policy).unwrap();
        let before = plan.clone();
        assert_eq!(
            plan.consume_counter_extent(0, 2),
            Err(CounterHistoryError::Policy)
        );
        assert_eq!(plan, before);
    }

    let initial = counter_history_plan(2);
    for (first, end, expected) in [
        (0, 0, CounterHistoryError::Extent),
        (0, 1, CounterHistoryError::Extent),
        (0, 3, CounterHistoryError::Extent),
        (1, 2, CounterHistoryError::Frontier),
        (0, u32::MAX, CounterHistoryError::Extent),
    ] {
        let mut plan = initial.clone();
        assert_eq!(plan.consume_counter_extent(first, end), Err(expected));
        assert_eq!(
            plan, initial,
            "refused extent [{first},{end}) mutates nothing"
        );
    }
    let mut sparse = initial.clone();
    sparse.slots[1].index = 7;
    let mut inactive = initial.clone();
    inactive.deactivate(1);
    for mut plan in [sparse, inactive] {
        let before = plan.clone();
        assert_eq!(
            plan.consume_counter_extent(0, 2),
            Err(CounterHistoryError::Topology)
        );
        assert_eq!(plan, before);
    }

    let mut history = initial;
    history.consume_counter_extent(0, 2).unwrap();
    let before = history.clone();
    assert_eq!(
        history.consume_counter_extent(0, 2),
        Err(CounterHistoryError::Frontier)
    );
    assert_eq!(
        history, before,
        "consumption cannot replay or refund an extent"
    );

    // Make an otherwise consistent short plan: only its consumed floor is wrong.
    let mut truncated = history.clone();
    truncated.slots.truncate(1);
    truncated.aggregate_owners.truncate(1);
    truncated.slot_by_key.retain(|_, position| *position < 1);
    assert!(truncated.validate_slot_index().is_err());
    let mut changed_policy = history;
    changed_policy.admission_policy = AdmissionPolicy::detailed();
    assert!(changed_policy.validate_slot_index().is_err());
}

#[test]
fn counter_consumption_preserves_inactive_published_positions() {
    let mut history = counter_history_plan(2);
    history.consume_counter_extent(0, 2).unwrap();
    let consumed = history.clone();
    assert_eq!(
        consumed.counter_consumed_end(),
        2,
        "clone retains consumption"
    );
    let before = history.clone();
    assert!(
        history
            .attested_subset(&BTreeSet::from([PinnedObjectId(7)]), &BTreeSet::new())
            .is_err(),
        "a consumed plan cannot become a fresh renumbered subset"
    );
    assert_eq!(history, before);

    let delta = history.extend_exact(counter_history_plan(3)).unwrap();
    assert_eq!(delta.new.len(), 1);
    assert_eq!(delta.new[0].index, 2);
    assert_eq!(history.counter_consumed_end(), 2);
    assert_eq!(history.slots[..2], consumed.slots);
    history.consume_counter_extent(2, 3).unwrap();

    // Publication belongs to the directory. A consumed row may already
    // be published; inactivity cannot erase its original identity/owner.
    let old = history.slots[1].clone();
    history.deactivate(1);
    let mapping = history.excise_unlinked_tail_cells(0, &BTreeSet::from([1]));
    assert_eq!(mapping, [0, 1, 2]);
    assert_eq!(history.slots[1], old);
    assert_eq!(history.module_of_slot(1), Some(ModuleId(0)));
    assert_eq!(history.active_module_of_slot(1), None);
    assert!(!history.is_active(1));
    assert_eq!(history.counter_consumed_end(), 3);
    assert_eq!(consumed.counter_consumed_end(), 2, "clone is independent");
    assert!(history.validate_slot_index().is_ok());
}

#[test]
fn unconsumed_policies_preserve_tail_cleanup() {
    for policy in [
        AdmissionPolicy::detailed(),
        inventory_policy(8),
        counters_policy(8),
    ] {
        let fixture = counter_history_plan(3);
        let mut initial = AttachPlan::from_slots_with_policy(fixture.slots, policy).unwrap();
        initial.modules = fixture.modules;
        assert_eq!(initial.counter_consumed_end(), 0);

        let mut withdrawn = initial.clone();
        withdrawn.deactivate(1);
        withdrawn.deactivate(2);
        withdrawn.withdraw_unlinked_additions(1);
        assert_eq!(withdrawn.slots, initial.slots[..1]);
        assert_eq!(withdrawn.counter_consumed_end(), 0);
        assert!(withdrawn.validate_slot_index().is_ok());

        let mut compacted = initial.clone();
        compacted.deactivate(1);
        assert_eq!(
            compacted.excise_unlinked_tail_cells(1, &BTreeSet::from([0, 1, 99])),
            [0, u32::MAX, 1]
        );
        assert_eq!(compacted.slots[0], initial.slots[0]);
        assert_eq!(compacted.slots[1].index, 1);
        assert_eq!(
            AttachKey::of(&compacted.slots[1]),
            AttachKey::of(&initial.slots[2])
        );
        assert_eq!(compacted.counter_consumed_end(), 0);
        assert!(compacted.validate_slot_index().is_ok());

        let mut active_tail = initial.clone();
        active_tail.deactivate(1);
        let before = active_tail.clone();
        active_tail.withdraw_unlinked_additions(1);
        assert_eq!(
            active_tail, before,
            "active tail cells still prevent withdrawal"
        );

        let subset = initial
            .attested_subset(&BTreeSet::from([PinnedObjectId(7)]), &BTreeSet::new())
            .unwrap();
        assert_eq!(subset.slots, initial.slots);
        assert_eq!(subset.counter_consumed_end(), 0);
    }
    let default = AttachPlan::from_slots(counter_history_plan(1).slots);
    assert_eq!(default.admission_policy(), AdmissionPolicy::detailed());
    assert_eq!(default.counter_consumed_end(), 0);
}

#[test]
fn counters_admits_a_complete_union_and_refuses_a_module_whole() {
    let sources: Vec<_> = (0..3)
        .map(|index| {
            scanned_with(
                ObjectKey {
                    device: TEST_OBJECT.device,
                    inode: TEST_OBJECT.inode + index,
                },
                &format!("/opt/counter-{index}.so"),
                (0..4).map(|n| n * 8),
            )
        })
        .collect();
    let plan = build_from_test_sources_with_policy(&sources, &[], counters_policy(12));
    assert_eq!(plan.slots.len(), 12);
    assert!(plan.modules_skipped.is_empty());
    assert_eq!(plan.admission_policy(), counters_policy(12));
    assert!(plan.slots.iter().all(|slot| slot.descriptor_index == 0
        && slot.semantics == SlotSemantics::COUNT_ONLY
        && !slot.semantic_authorized));
    assert!(plan.validate_slot_index().is_ok());

    let refused = build_from_test_sources_with_policy(&sources, &[], counters_policy(4));
    assert_eq!(refused.slots.len(), 4);
    assert_eq!(refused.modules_skipped.len(), 2);
    assert!(
        refused
            .slots
            .iter()
            .all(|slot| slot.object == refused.slots[0].object)
    );
    assert!(
        refused
            .modules_skipped
            .iter()
            .all(|skip| skip.reason.contains("counter endpoints"))
    );
    let none = build_from_test_sources_with_policy(&sources[..1], &[], counters_policy(3));
    assert!(
        none.slots.is_empty(),
        "a refused provider leaves no partial union"
    );
    assert!(none.modules.is_empty());
    assert_eq!(none.modules_skipped.len(), 1);

    let all_tables = build_from_test_sources_with_policy(
        &[scanned_with_heuristic_tables(64)],
        &[],
        counters_policy(64),
    );
    assert_eq!(all_tables.slots.len(), 64);
    assert_eq!(all_tables.uncorroborated_candidates, 0);
    let past_legacy_slots = build_from_test_sources_with_policy(
        &[scanned_with(
            TEST_OBJECT,
            "/opt/counter-large.so",
            (0..513).map(|index| index * 8),
        )],
        &[],
        counters_policy(513),
    );
    assert_eq!(past_legacy_slots.slots.len(), 513);
    assert_eq!(past_legacy_slots.slots[512].index, 512);
    assert!(past_legacy_slots.modules_skipped.is_empty());

    let rebuilt = refused.rebuild_from_sources(&sources, &[], &PinnedObjects::empty());
    assert_eq!(rebuilt.admission_policy(), counters_policy(4));
    let descriptor = crate::kinds::function_id("C_Sign").unwrap() + 1;
    let error = AttachPlan::from_slots_with_policy(
        vec![exact_slot(
            0,
            PinnedObjectId(7),
            0x10,
            descriptor,
            vec![ModuleId(0)],
        )],
        counters_policy(1),
    )
    .unwrap_err();
    assert!(
        error.contains("counter") && error.contains("count-only"),
        "{error}"
    );

    // These are the existing runtime factories. An absent explicit
    // counter admission request keeps their previous policy selection.
    let detailed = build_from_reconciled_modules(&sources);
    assert_eq!(detailed.admission_policy(), AdmissionPolicy::detailed());
    let inventory = build_from_test_sources_with_policy(&sources, &[], inventory_policy(12));
    assert_eq!(inventory.admission_policy(), inventory_policy(12));
    assert_eq!(inventory.slots.len(), 12);
}

#[test]
fn counter_growth_preserves_allocated_positions_and_refuses_whole_module() {
    let aliased = manifest_with(vec![resolved("C_Sign", 0x10), resolved("C_Verify", 0x10)]);
    let mut other_inode = manifest_with(vec![resolved("C_Sign", 0x10)]);
    assert_eq!(
        aliased.provenance_objects[0].identity.sha256,
        other_inode.provenance_objects[0].identity.sha256
    );
    other_inode.provenance_objects[0].inode = 99;
    let initial =
        build_from_test_sources_with_policy(&[], &[aliased, other_inode], counters_policy(3));
    assert_eq!(
        initial.slots.len(),
        2,
        "equal bytes do not merge different physical objects"
    );
    assert_eq!(
        initial
            .slots
            .iter()
            .map(AttachKey::of)
            .collect::<BTreeSet<_>>(),
        BTreeSet::from([
            AttachKey {
                object: PinnedObjectId(42),
                file_offset: 0x10
            },
            AttachKey {
                object: PinnedObjectId(99),
                file_offset: 0x10
            },
        ])
    );
    let alias = initial
        .slots
        .iter()
        .find(|slot| slot.object == PinnedObjectId(42))
        .unwrap();
    assert_eq!(alias.names, ["C_Sign", "C_Verify"]);
    assert!(alias.aliased);
    let prefix: Vec<_> = initial
        .slots
        .iter()
        .map(|slot| (slot.index, AttachKey::of(slot)))
        .collect();
    let mut plan = initial.clone();
    let surviving = counters_plan(vec![initial.slots[0].clone()], initial.modules.clone(), 3);
    let retired = plan.extend_exact(surviving).unwrap();
    assert_eq!(retired.retire.len(), 1);
    assert_eq!(retired.retire[0].index, 1);
    assert!(!plan.is_active(1));
    let appended = plan.extend_exact(initial.clone()).unwrap();
    assert_eq!(appended.new.len(), 1);
    assert_eq!(appended.new[0].index, 2);
    assert_eq!(AttachKey::of(&appended.new[0]), prefix[1].1);
    assert!(!plan.is_active(1));
    assert!(plan.is_active(2));
    assert_eq!(
        plan.slots[..2]
            .iter()
            .map(|slot| (slot.index, AttachKey::of(slot)))
            .collect::<Vec<_>>(),
        prefix
    );

    let mut one_more = initial.slots.clone();
    one_more.push(exact_slot(
        2,
        initial.slots[0].object,
        0x1000,
        0,
        initial.slots[0].module_ids.clone(),
    ));
    let candidate = counters_plan(one_more, initial.modules.clone(), 3);
    let before = plan.clone();
    let error = plan.extend_exact(candidate).unwrap_err();
    assert!(error.contains("counter endpoints"), "{error}");
    assert_eq!(plan, before, "retired IDs cannot fund a partial extension");
    for policy in [
        counters_policy(4),
        AdmissionPolicy::detailed(),
        inventory_policy(3),
    ] {
        let mut mismatch =
            AttachPlan::from_slots_with_policy(initial.slots.clone(), policy).unwrap();
        mismatch.modules = initial.modules.clone();
        let error = plan.extend_exact(mismatch).unwrap_err();
        assert!(error.contains("admission policy"), "{error}");
        assert_eq!(plan, before, "policy/budget mismatch must precede mutation");
    }
}

#[test]
fn selection_table_capacity_refusal_names_the_counters_resource() {
    let object = PinnedObjectId(7);
    let allocated = counters_plan(
        vec![exact_slot(0, object, 0x10, 0, vec![ModuleId(0)])],
        vec![exact_module(0, object)],
        2,
    );
    let mut rebuilt = counters_plan(vec![], allocated.modules.clone(), 2);
    rebuilt
        .add_selection_table(
            &allocated,
            ModuleId(0),
            [selection_target(object, 0x20, "C_Encrypt")],
        )
        .unwrap();
    assert_eq!(rebuilt.slots.len(), 1);
    assert_eq!(rebuilt.slots[0].descriptor_index, 0);
    assert_eq!(rebuilt.slots[0].semantics, SlotSemantics::COUNT_ONLY);
    assert!(!rebuilt.slots[0].semantic_authorized);
    let before = rebuilt.clone();
    let error = rebuilt
        .add_selection_table(
            &allocated,
            ModuleId(0),
            [selection_target(object, 0x30, "C_Decrypt")],
        )
        .unwrap_err();
    assert!(
        error.contains("selection table needs 1 more of the 2 counter endpoints"),
        "{error}"
    );
    assert_eq!(rebuilt, before, "a refused table leaves no prefix");
}

#[test]
fn inventory_admits_all_sixty_four_heuristic_tables_while_detailed_admits_published_only() {
    let scanned = provider_with_tables(92, "/opt/heuristic.so", 64, 103, false);
    let other = provider_with_tables(93, "/opt/other.so", 1, 68, false);

    // Route A: Detailed admits only published tables (none here), so
    // the layer takes no slots beside the provider; Inventory admits
    // whole under its complete-union rule.
    let detailed = build_from_reconciled_modules(&[scanned.clone(), other]);
    assert_eq!(detailed.admission_policy(), AdmissionPolicy::detailed());
    assert_eq!(slots_of(&detailed, 93), 68, "provider admitted first");
    assert_eq!(slots_of(&detailed, 92), 0, "published-only takes no slots");
    assert_eq!(detailed.modules_skipped.len(), 1);
    assert!(
        is_closure_awaiting_publication(&detailed.modules_skipped[0].reason),
        "{:?}",
        detailed.modules_skipped[0]
    );

    let inventory = build_from_test_sources_with_policy(
        std::slice::from_ref(&scanned),
        &[],
        inventory_policy(64 * 103),
    );
    assert_eq!(inventory.slots.len(), 64 * 103);
    assert_eq!(inventory.uncorroborated_candidates, 0);
    assert!(inventory.slots.iter().all(|slot| slot.descriptor_index == 0
        && slot.semantics == SlotSemantics::COUNT_ONLY
        && !slot.semantic_authorized));
    assert!(
        inventory
            .slots
            .iter()
            .any(|slot| slot.file_offset == (64 * 103 - 1) * 8),
        "the endpoint in the last heuristic table is admitted"
    );
}

#[test]
fn inventory_checked_constructor_rejects_invalid_indices_and_duplicate_targets() {
    let object = PinnedObjectId(7);
    let non_dense = vec![exact_slot(1, object, 0x10, 0, vec![ModuleId(0)])];
    assert!(AttachPlan::from_slots_with_policy(non_dense, inventory_policy(2)).is_err());

    let duplicate = vec![
        exact_slot(0, object, 0x10, 0, vec![ModuleId(0)]),
        exact_slot(1, object, 0x10, 0, vec![ModuleId(0)]),
    ];
    assert!(AttachPlan::from_slots_with_policy(duplicate, inventory_policy(2)).is_err());
}

#[test]
fn inventory_multi_provider_rebuild_crosses_512_without_duplicate_view_allocations() {
    let sources: Vec<_> = (0..9)
        .map(|index| {
            let key = ObjectKey {
                device: TEST_OBJECT.device,
                inode: TEST_OBJECT.inode + index,
            };
            scanned_with(
                key,
                &format!("/opt/provider-{index}.so"),
                (0..64).map(|n| n * 8),
            )
        })
        .collect();
    let policy = inventory_policy(576);
    let mut plan = build_from_test_sources_with_policy(&sources[..8], &[], policy);
    assert_eq!(plan.slots.len(), 512);

    let mut duplicate_views = sources.clone();
    for source in &sources {
        let mut another_view = source.clone();
        another_view.scanned.view = ProcessViewId(1);
        duplicate_views.push(another_view);
    }
    let rebuilt = plan.rebuild_from_sources(&duplicate_views, &[], &PinnedObjects::empty());
    assert_eq!(rebuilt.slots.len(), 576);
    assert!(rebuilt.modules_skipped.is_empty());
    let delta = plan.extend_exact(rebuilt).unwrap();
    assert_eq!(delta.new.len(), 64);
    assert_eq!(plan.slots.len(), 576);
    assert!(plan.is_active(575));
    assert!(delta.retire.is_empty());

    let refused = build_from_test_sources_with_policy(&sources, &[], inventory_policy(575));
    assert_eq!(
        refused.slots.len(),
        512,
        "the ninth provider is refused whole"
    );
    assert_eq!(refused.modules_skipped.len(), 1);
    assert!(
        refused
            .slots
            .iter()
            .all(|slot| slot.object != sources[8].object)
    );

    let mut expanded = sources.clone();
    expanded[8] = scanned_with(
        sources[8].scanned.key,
        "/opt/provider-8.so",
        (0..65).map(|n| n * 8),
    );
    let rebuilt = plan.rebuild_from_sources(&expanded, &[], &PinnedObjects::empty());
    assert_eq!(rebuilt.modules_skipped.len(), 1);
    assert_eq!(rebuilt.modules_skipped[0].subject, "/opt/provider-8.so");
    assert!(
        rebuilt.modules_skipped[0]
            .reason
            .starts_with("admitted module needs 1 more;"),
        "{:?}",
        rebuilt.modules_skipped[0]
    );
    // The over-budget provider was already admitted: it keeps its 64
    // endpoints and leaves no new prefix (G-03).
    assert_eq!(
        rebuilt.slots.len(),
        576,
        "an over-budget admitted provider keeps its endpoints and adds no prefix"
    );
    assert!(
        rebuilt
            .slots
            .iter()
            .all(|slot| slot.object != sources[8].object || slot.file_offset < 64 * 8),
        "no endpoint of the growth is admitted"
    );
    assert_eq!(
        plan.slots.len(),
        576,
        "building a snapshot does not mutate allocations"
    );
    // A capacity refusal is neither an unload nor quiescence evidence:
    // applying the refused snapshot retires no old probe and allocates
    // nothing.
    let delta = plan.extend_exact(rebuilt).unwrap();
    assert!(delta.new.is_empty());
    assert!(delta.replace.is_empty());
    assert!(delta.retire.is_empty());
    assert_eq!(plan.active_slot_count(), 576);
}

#[test]
fn inventory_selection_overlaps_and_deduplicates_beyond_512() {
    let object = PinnedObjectId(7);
    let slots = (0..513)
        .map(|index| exact_slot(index, object, u64::from(index) * 8, 0, vec![ModuleId(0)]))
        .collect();
    let mut allocated = inventory_plan(slots, vec![exact_module(0, object)], 514);
    let mut selection = allocated.clone();
    selection
        .add_selection_table(
            &allocated,
            ModuleId(0),
            [
                selection_target(object, 0, "C_Sign"),
                selection_target(object, 0x10000, "C_Encrypt"),
                selection_target(object, 0x10000, "C_Decrypt"),
            ],
        )
        .unwrap();
    assert_eq!(selection.slots.len(), 514);
    let delta = allocated.extend_exact(selection).unwrap();
    assert_eq!(delta.new.len(), 1);
    assert_eq!(delta.new[0].index, 513);
    assert_eq!(delta.new[0].names, ["C_Decrypt", "C_Encrypt"]);
    assert!(delta.new[0].aliased);
    assert_eq!(delta.new[0].semantics, SlotSemantics::COUNT_ONLY);
}

#[test]
fn inventory_unequal_budgets_reject_extension_and_selection_without_mutation() {
    let object = PinnedObjectId(7);
    let slots = vec![exact_slot(0, object, 0x10, 0, vec![ModuleId(0)])];
    let mut accepted = inventory_plan(slots.clone(), vec![exact_module(0, object)], 513);
    let unequal = inventory_plan(slots, vec![exact_module(0, object)], 514);
    let before = accepted.clone();
    assert!(accepted.extend_exact(unequal.clone()).is_err());
    assert_eq!(accepted, before);
    assert!(
        accepted
            .add_selection_table(
                &unequal,
                ModuleId(0),
                [selection_target(object, 0x20, "C_Encrypt")],
            )
            .is_err()
    );
    assert_eq!(accepted, before);
}

#[test]
fn inventory_admission_rejects_slot_count_overflow() {
    let policy = inventory_policy(1);

    assert!(policy.checked_required(usize::MAX, 1).is_err());
}

#[test]
fn inventory_unions_published_heuristic_forwarded_aliased_and_distinct_equal_bytes() {
    use crate::discovery::scan::{ScannedEntry, ScannedTable};

    let mut scanned = scanned_with(TEST_OBJECT, "/opt/p11.so", [0x10]);
    scanned.scanned.tables[0].live_return = true;
    let forwarded_key = ObjectKey {
        device: Device { major: 8, minor: 1 },
        inode: 77,
    };
    scanned.scanned.tables[0].entries.push(ScannedEntry {
        name: "C_Encrypt",
        object: forwarded_key,
        object_path: "/opt/forwarded.so".into(),
        file_offset: 0x20,
    });
    scanned.entry_objects[0].push(PinnedObjectId(77));
    scanned.forward_verified[0].push(false);
    scanned.scanned.tables.push(ScannedTable {
        version: (2, 40),
        walk: "full",
        entries: vec![ScannedEntry {
            name: "C_Decrypt",
            object: TEST_OBJECT,
            object_path: "/opt/p11.so".into(),
            file_offset: 0x30,
        }],
        null_entries: vec![],
        unpinned: vec![],
        address: 0x9000,
        file_offset: Some(0x1000),
        live_return: false,
        manifest_supported: false,
        extension_impossible: false,
    });
    scanned.entry_objects.push(vec![scanned.object]);
    scanned.forward_verified.push(vec![false]);

    let aliased = manifest_with(vec![resolved("C_Sign", 0x10), resolved("C_Verify", 0x10)]);
    let mut equal_bytes_other_object = manifest_with(vec![resolved("C_Sign", 0x10)]);
    equal_bytes_other_object.provenance_objects[0].inode = 99;

    let plan = build_from_test_sources_with_policy(
        &[scanned],
        &[aliased, equal_bytes_other_object],
        inventory_policy(4),
    );
    let keys: BTreeSet<_> = plan.slots.iter().map(AttachKey::of).collect();
    assert_eq!(
        keys,
        BTreeSet::from([
            AttachKey {
                object: PinnedObjectId(42),
                file_offset: 0x10,
            },
            AttachKey {
                object: PinnedObjectId(42),
                file_offset: 0x30,
            },
            AttachKey {
                object: PinnedObjectId(77),
                file_offset: 0x20,
            },
            AttachKey {
                object: PinnedObjectId(99),
                file_offset: 0x10,
            },
        ])
    );
    let alias = plan
        .slots
        .iter()
        .find(|slot| slot.object == PinnedObjectId(42) && slot.file_offset == 0x10)
        .unwrap();
    assert_eq!(alias.names, ["C_Sign", "C_Verify"]);
    assert!(alias.aliased);
    assert!(
        plan.slots
            .iter()
            .all(|slot| slot.semantics == SlotSemantics::COUNT_ONLY)
    );
}

#[test]
fn inventory_initial_admission_is_exact_at_budget_and_refuses_one_over_whole() {
    let scanned = scanned_with(TEST_OBJECT, "/opt/p11.so", [0, 8, 16]);
    let exact = build_from_test_sources_with_policy(
        std::slice::from_ref(&scanned),
        &[],
        inventory_policy(3),
    );
    assert_eq!(exact.slots.len(), 3);
    assert!(exact.modules_skipped.is_empty());

    let over = build_from_test_sources_with_policy(&[scanned], &[], inventory_policy(2));
    assert!(over.slots.is_empty(), "a refused module leaves no prefix");
    assert!(over.modules.is_empty());
    assert_eq!(over.modules_skipped.len(), 1);
    assert!(over.modules_skipped[0].reason.contains("only 2"));
}

#[test]
fn inventory_budget_is_carried_through_bootstrap_rebuild_selection_and_extension() {
    let object = PinnedObjectId(7);
    let mut bootstrap = inventory_plan(vec![], vec![exact_module(0, object)], 1);
    bootstrap
        .add_provisional_get_function_list(ProvisionalGetFunctionList {
            module: ModuleId(0),
            object,
            object_path: "/opt/p11.so".into(),
            file_offset: 0x10,
        })
        .unwrap();
    assert!(
        bootstrap
            .add_provisional_get_function_list(ProvisionalGetFunctionList {
                module: ModuleId(0),
                object,
                object_path: "/opt/p11.so".into(),
                file_offset: 0x20,
            })
            .is_err()
    );

    let mut committed = inventory_plan(
        vec![exact_slot(0, object, 0x10, 0, vec![ModuleId(0)])],
        vec![exact_module(0, object)],
        3,
    );
    let key = ObjectKey {
        device: Device { major: 8, minor: 1 },
        inode: u64::from(object.0),
    };
    let rebuilt = committed.rebuild_from_sources(
        &[scanned_with(key, "/opt/p11.so", [0x10, 0x20, 0x30])],
        &[],
        &PinnedObjects::empty(),
    );
    assert_eq!(rebuilt.admission_policy(), inventory_policy(3));
    let delta = committed.extend_exact(rebuilt).unwrap();
    assert_eq!(delta.new.len(), 2);
    assert_eq!(committed.slots.len(), 3);

    let mut selection = committed.clone();
    let before = selection.clone();
    assert!(
        selection
            .add_selection_table(
                &committed,
                ModuleId(0),
                [selection_target(object, 0x40, "C_Encrypt")],
            )
            .is_err()
    );
    assert_eq!(selection, before, "selection refusal is atomic");

    let detailed = exact_plan(
        vec![exact_slot(0, object, 0x10, 0, vec![ModuleId(0)])],
        vec![exact_module(0, object)],
    );
    let before = committed.clone();
    assert!(committed.extend_exact(detailed).is_err());
    assert_eq!(committed, before, "mode policy cannot change in extension");
}

#[test]
fn inventory_retirement_never_reuses_ids_or_refunds_lifetime_budget() {
    let object = PinnedObjectId(7);
    let slots = vec![
        exact_slot(0, object, 0x10, 0, vec![ModuleId(0)]),
        exact_slot(1, object, 0x20, 0, vec![ModuleId(0)]),
    ];
    let mut plan = inventory_plan(slots, vec![exact_module(0, object)], 3);
    let surviving = inventory_plan(
        vec![exact_slot(0, object, 0x10, 0, vec![ModuleId(0)])],
        vec![exact_module(0, object)],
        3,
    );
    plan.extend_exact(surviving).unwrap();
    assert!(!plan.is_active(1));

    let reappeared = inventory_plan(
        vec![
            exact_slot(0, object, 0x10, 0, vec![ModuleId(0)]),
            exact_slot(1, object, 0x20, 0, vec![ModuleId(0)]),
        ],
        vec![exact_module(0, object)],
        3,
    );
    let delta = plan.extend_exact(reappeared).unwrap();
    assert_eq!(delta.new[0].index, 2);
    assert!(!plan.is_active(1));

    let one_more = inventory_plan(
        vec![
            exact_slot(0, object, 0x10, 0, vec![ModuleId(0)]),
            exact_slot(1, object, 0x20, 0, vec![ModuleId(0)]),
            exact_slot(2, object, 0x30, 0, vec![ModuleId(0)]),
        ],
        vec![exact_module(0, object)],
        3,
    );
    let before = plan.clone();
    assert!(plan.extend_exact(one_more).is_err());
    assert_eq!(plan, before, "retirement does not refund an endpoint id");
}

/// A provider object publishing `tables` distinct function tables of
/// `entries` endpoints each, every endpoint inside the object itself.
/// `live_return` corroborates every table (a live `C_GetFunctionList`
/// return), which makes the module a corroborated provider.
fn provider_with_tables(
    inode: u32,
    path: &str,
    tables: usize,
    entries: usize,
    live_return: bool,
) -> ReconciledModule {
    use crate::discovery::scan::{ScannedEntry, ScannedTable};

    let key = scanned_key(PinnedObjectId(inode));
    let mut module = scanned_with(key, path, []);
    let object = module.object;
    module.scanned.tables = (0..tables)
        .map(|table| ScannedTable {
            version: (2, 40),
            walk: "full",
            entries: (0..entries)
                .map(|entry| ScannedEntry {
                    name: "C_Sign",
                    object: key,
                    object_path: path.into(),
                    file_offset: ((table * entries + entry) * 8) as u64,
                })
                .collect(),
            null_entries: vec![],
            unpinned: vec![],
            address: 0x10_0000 + table as u64 * 0x1000,
            file_offset: Some(table as u64 * 0x1000),
            live_return,
            manifest_supported: false,
            extension_impossible: false,
        })
        .collect();
    module.entry_objects = vec![vec![object; entries]; tables];
    module.forward_verified = vec![vec![false; entries]; tables];
    module
}

fn test_identity(ino: u64, sha: &str) -> TargetObject {
    TargetObject {
        dev: (8, 1),
        ino,
        sha256: Some(sha.into()),
    }
}

fn scoped_plan(modules: &[ReconciledModule], scope: AdmissionScope) -> AttachPlan {
    build_from_sources_scoped(modules, &[], &PinnedObjects::empty(), false, scope, false)
}

fn scoped_plan_with_counter_hint(
    modules: &[ReconciledModule],
    scope: AdmissionScope,
) -> AttachPlan {
    build_from_sources_scoped(modules, &[], &PinnedObjects::empty(), false, scope, true)
}

fn slots_of(plan: &AttachPlan, inode: u32) -> usize {
    plan.slots
        .iter()
        .filter(|slot| slot.object == PinnedObjectId(inode))
        .count()
}

fn refusal_of<'a>(plan: &'a AttachPlan, path: &str) -> Option<&'a Skipped> {
    plan.modules_skipped
        .iter()
        .find(|skipped| skipped.subject == path)
}

/// Named-closure prefix width in tables: reserve-capped leading
/// templates, at most the per-object table cap.
fn named_closure_prefix_tables() -> usize {
    ((MAX_SLOTS as usize - shared_scope_reserve(MAX_SLOTS as usize)) / 103)
        .min(MAX_TABLES_PER_OBJECT)
}

fn replace_table_targets(
    module: &mut ReconciledModule,
    table: usize,
    targets: &[(&'static str, u32, u64)],
) {
    module.scanned.tables[table].entries = targets
        .iter()
        .map(
            |&(name, object, file_offset)| crate::discovery::scan::ScannedEntry {
                name,
                object: scanned_key(PinnedObjectId(object)),
                object_path: if PinnedObjectId(object) == module.object {
                    module.scanned.path.clone()
                } else {
                    format!("/opt/obj{object}.so")
                },
                file_offset,
            },
        )
        .collect();
    module.entry_objects[table] = targets
        .iter()
        .map(|&(_, object, _)| PinnedObjectId(object))
        .collect();
    module.forward_verified[table] = vec![false; targets.len()];
}

/// The first table's three fresh keys already fail, but the whole group
/// wants five: aliases/views/overlap dedup, equal offsets on distinct
/// objects stay distinct, and another admitted module's key costs no slot.
#[test]
fn whole_module_demand_unions_later_tables_views_aliases_and_shared_targets() {
    let existing = provider_with_tables(201, "/opt/existing.so", 1, MAX_SLOTS as usize - 2, true);
    // Heuristic: class orders the corroborated crowder first at any
    // width, so the demand union is what the refusal reports.
    let mut refused = provider_with_tables(202, "/opt/refused.so", 2, 4, false);
    replace_table_targets(
        &mut refused,
        0,
        &[
            ("C_Sign", 202, 0x10),
            ("C_Sign", 202, 0x20),
            ("C_Sign", 202, 0x30),
            ("C_Sign", 201, 0),
        ],
    );
    replace_table_targets(
        &mut refused,
        1,
        &[
            ("C_Sign", 202, 0x30),
            ("C_Sign", 202, 0x40),
            ("C_Verify", 202, 0x40),
            ("C_Sign", 203, 0x40),
        ],
    );
    let mut repeated_view = refused.clone();
    repeated_view.scanned.view = ProcessViewId(99);
    let plan = scoped_plan(&[refused, repeated_view, existing], AdmissionScope::Shared);

    assert_eq!(plan.slots.len(), MAX_SLOTS as usize - 2);
    assert_eq!(plan.modules.len(), 1, "no refused prefix or duplicate view");
    assert_eq!(plan.modules_skipped.len(), 1);
    let refusal = refusal_of(&plan, "/opt/refused.so").unwrap();
    assert!(
        refusal.reason.starts_with("module needs 5 more;"),
        "{refusal:?}"
    );
}

#[test]
fn whole_module_demand_preserves_the_shared_reserve() {
    let reserve = shared_scope_reserve(MAX_SLOTS as usize);
    let open = MAX_SLOTS as usize - reserve;
    let existing = provider_with_tables(211, "/opt/existing.so", 1, open - 2, false);
    let refused = provider_with_tables(212, "/opt/refused.so", 2, 3, false);
    let plan = scoped_plan(&[existing, refused], AdmissionScope::Shared);

    assert_eq!(plan.slots.len(), open - 2);
    let refusal = refusal_of(&plan, "/opt/refused.so").unwrap();
    assert!(
        refusal.reason.starts_with("module needs 6 more;"),
        "{refusal:?}"
    );
    assert!(
        refusal.reason.contains(&format!("{reserve} are reserved")),
        "{refusal:?}"
    );
}

/// Broad admission requires the scan union too, even when a manifest
/// subset has already failed before any scan-table demand is considered.
#[test]
fn whole_module_demand_unions_scan_after_an_early_manifest_refusal() {
    let mut scan = provider_with_tables(42, "/opt/p11.so", 2, 3, false);
    replace_table_targets(
        &mut scan,
        0,
        &[
            ("C_Sign", 42, 0),
            ("C_Sign", 42, 0x100000),
            ("C_Verify", 42, 0x100008),
        ],
    );
    replace_table_targets(
        &mut scan,
        1,
        &[
            ("C_Sign", 42, 0x100008),
            ("C_Sign", 42, 0x100010),
            ("C_Verify", 42, 0),
        ],
    );
    let manifest = manifest_with(
        (0..=MAX_SLOTS)
            .map(|index| resolved("C_Sign", u64::from(index) * 8))
            .collect(),
    );
    let plan = build_from_sources_with(
        &[scan],
        &[manifest],
        &[],
        |key, _| u32::try_from(key.inode).ok().map(PinnedObjectId),
        |_, _| true,
        None,
        None,
        ExistingAllocation {
            slots: 0,
            active: &BTreeMap::new(),
            revivable: &BTreeMap::new(),
            retired_keys: &BTreeMap::new(),
            retired_slots: &BTreeSet::new(),
            prior_slots: &[],
            prior_identities: &BTreeMap::new(),
            owned: &BTreeMap::new(),
            first_plan: None,
            first_plan_had_provider: false,
        },
        true,
        AdmissionPolicy::detailed(),
        AdmissionScope::Named,
        false,
    );

    assert!(plan.slots.is_empty() && plan.modules.is_empty());
    assert_eq!(plan.modules_skipped.len(), 1);
    assert!(
        plan.modules_skipped[0]
            .reason
            .starts_with(&format!("module needs {} more;", MAX_SLOTS + 4)),
        "{:?}",
        plan.modules_skipped
    );
}

#[test]
fn whole_module_demand_excludes_scan_targets_without_a_valid_table() {
    let existing = provider_with_tables(221, "/opt/existing.so", 1, MAX_SLOTS as usize - 2, true);
    // Heuristic: class orders the corroborated crowder first at any
    // width, so the demand union is what the refusal reports.
    let refused = provider_with_tables(222, "/opt/refused.so", 2, 3, false);
    let mut lowered = lower_scanned(&refused);
    for (table, offset) in [(None, 0x9000), (Some(2), 0xa000)] {
        let mut stray = lower_scanned(&refused).targets.remove(0);
        stray.table = table;
        stray.file_offset = offset;
        lowered.targets.push(stray);
    }
    lowered.entries_seen = lowered.targets.len();
    let plan = merge(
        vec![lower_scanned(&existing), lowered],
        0,
        "absent".into(),
        &BTreeMap::new(),
        ExistingAllocation {
            slots: 0,
            active: &BTreeMap::new(),
            revivable: &BTreeMap::new(),
            retired_keys: &BTreeMap::new(),
            retired_slots: &BTreeSet::new(),
            prior_slots: &[],
            prior_identities: &BTreeMap::new(),
            owned: &BTreeMap::new(),
            first_plan: None,
            first_plan_had_provider: false,
        },
        false,
        AdmissionPolicy::detailed(),
        AdmissionScope::Shared,
        false,
    );

    let refusal = refusal_of(&plan, "/opt/refused.so").unwrap();
    assert!(
        refusal.reason.starts_with("module needs 6 more;"),
        "{refusal:?}"
    );
    assert_eq!(plan.slots.len(), MAX_SLOTS as usize - 2);
}

#[test]
fn whole_module_demand_keeps_named_heuristic_subset_reporting() {
    let existing = provider_with_tables(231, "/opt/existing.so", 1, MAX_SLOTS as usize - 2, false);
    // Four tables stay a heuristic object (five would be a closure array,
    // decided whole): the K4 prefix and spill below are the heuristic rule.
    let refused = provider_with_tables(232, "/opt/refused.so", 4, 3, false);
    let named = scoped_plan(&[existing, refused.clone()], AdmissionScope::Named);
    let refusal = refusal_of(&named, "/opt/refused.so").unwrap();
    assert!(
        refusal.reason.starts_with("module needs 3 more;"),
        "{refusal:?}"
    );
    assert_eq!(named.slots.len(), MAX_SLOTS as usize - 2);

    let prefix = scoped_plan(std::slice::from_ref(&refused), AdmissionScope::Named);
    assert_eq!(
        prefix.slots.len(),
        12,
        "K4 admits its strongest four tables"
    );
    assert_eq!(prefix.uncorroborated_candidates, 0);
    assert!(prefix.modules_skipped.is_empty());

    // A heuristic object still takes a strongest-prefix subset with spill
    // when the budget, not the cap, runs out.
    let cramped = provider_with_tables(233, "/opt/cramped.so", 1, MAX_SLOTS as usize - 4, false);
    let subset = scoped_plan(&[cramped, refused], AdmissionScope::Named);
    assert_eq!(subset.slots.len(), MAX_SLOTS as usize - 1);
    assert_eq!(subset.uncorroborated_candidates, 3);
    assert!(subset.modules_skipped.is_empty());
}

/// Retired keys cost fresh lifetime slots if they reappear. A failed
/// growth keeps all old physical IDs and reports its nine-key union once.
#[test]
fn whole_module_demand_preserves_growth_and_retired_occupancy() {
    let existing = provider_with_tables(241, "/opt/existing.so", 1, MAX_SLOTS as usize - 12, true);
    let owner = provider_with_tables(242, "/opt/grown.so", 2, 2, true);
    let ended = provider_with_tables(243, "/opt/ended.so", 1, 4, true);
    let mut plan = scoped_plan(
        &[existing.clone(), owner.clone(), ended],
        AdmissionScope::Shared,
    );
    let without_ended = plan.rebuild_from_sources(
        &[existing.clone(), owner.clone()],
        &[],
        &PinnedObjects::empty(),
    );
    assert_eq!(plan.extend_exact(without_ended).unwrap().retire.len(), 4);
    let previous = plan.slots.clone();
    let mut grown = owner;
    replace_table_targets(
        &mut grown,
        0,
        &[
            ("C_Sign", 242, 0),
            ("C_Sign", 242, 8),
            ("C_Sign", 242, 0x10000),
            ("C_Sign", 242, 0x10008),
            ("C_Sign", 242, 0x10010),
            ("C_Sign", 242, 0x10018),
            ("C_Sign", 242, 0x10020),
        ],
    );
    replace_table_targets(
        &mut grown,
        1,
        &[
            ("C_Sign", 242, 16),
            ("C_Sign", 242, 24),
            ("C_Sign", 242, 0x10020),
            ("C_Sign", 242, 0x20000),
            ("C_Verify", 242, 0x20000),
            ("C_Sign", 242, 0x20008),
            ("C_Sign", 242, 0x20010),
            ("C_Sign", 241, 0),
            ("C_Sign", 243, 0),
        ],
    );

    for _ in 0..2 {
        let rebuilt = plan.rebuild_from_sources(
            &[existing.clone(), grown.clone()],
            &[],
            &PinnedObjects::empty(),
        );
        assert_eq!(rebuilt.modules_skipped.len(), 1);
        let omission = refusal_of(&rebuilt, "/opt/grown.so").unwrap();
        assert!(
            omission.reason.starts_with("admitted module needs 9 more;"),
            "{omission:?}"
        );
        assert!(omission.reason.contains("4 retired"), "{omission:?}");
        assert!(
            omission.reason.contains("kept its 4 attached endpoints"),
            "{omission:?}"
        );
        let delta = plan.extend_exact(rebuilt).unwrap();
        assert!(delta.new.is_empty() && delta.replace.is_empty() && delta.retire.is_empty());
        assert_eq!(plan.slots, previous, "no old identity or decoder changes");
        assert_eq!(plan.active_slot_count(), MAX_SLOTS as usize - 8);
        assert_eq!(
            plan.refused_modules().count(),
            1,
            "one omission across retries"
        );
    }
}

const P11_KIT: &str = "/usr/lib/x86_64-linux-gnu/libp11-kit.so.0.4.8";
const TRUST: &str = "/usr/lib/x86_64-linux-gnu/pkcs11/p11-kit-trust.so";
const SOFTHSM: &str = "/usr/lib/softhsm/libsofthsm2.so";

/// GT-5, the stock-desktop shape: an ambient `libp11-kit` decoding 64
/// closure tables, ambient `p11-kit-trust`, and the SoftHSM2 the workload
/// uses, all heuristic. Both scopes admit both single-table providers in
/// every discovery order. PA-5 C1, extended to shared scope by JK-22a:
/// the late-start closure takes a reserve-capped prefix immediately in
/// both scopes.
#[test]
fn shared_scope_admits_single_table_providers_ahead_of_a_proxy_closure_array() {
    let p11_kit = provider_with_tables(31, P11_KIT, 64, 103, false);
    let trust = provider_with_tables(32, TRUST, 1, 68, false);
    let softhsm = provider_with_tables(33, SOFTHSM, 1, 68, false);
    // 136 in use: default stops 2 tables short of the reserve, wide
    // stops at the K4 per-object cap.
    let tables = if cfg!(feature = "wide-detailed-2112") {
        4
    } else {
        2
    };

    let mixed = [p11_kit.clone(), trust.clone(), softhsm.clone()];
    let named = scoped_plan(&mixed, AdmissionScope::Named);
    assert_eq!(named.admission_scope(), AdmissionScope::Named);
    assert_eq!(slots_of(&named, 32), 68, "named scope admits p11-kit-trust");
    assert_eq!(slots_of(&named, 33), 68, "named scope admits SoftHSM");
    assert_eq!(
        slots_of(&named, 31),
        0,
        "published-only after providers ({tables} tables unused)"
    );
    let named_refusal = refusal_of(&named, P11_KIT).expect("gap reported");
    assert!(
        is_closure_awaiting_publication(&named_refusal.reason),
        "{}",
        named_refusal.reason
    );

    let orders = [
        [&p11_kit, &trust, &softhsm],
        [&p11_kit, &softhsm, &trust],
        [&trust, &p11_kit, &softhsm],
        [&trust, &softhsm, &p11_kit],
        [&softhsm, &p11_kit, &trust],
        [&softhsm, &trust, &p11_kit],
    ];
    for order in orders {
        let modules: Vec<_> = order.into_iter().cloned().collect();
        let shared = scoped_plan(&modules, AdmissionScope::Shared);
        let label: Vec<_> = modules.iter().map(|module| module.object.0).collect();

        assert_eq!(shared.admission_scope(), AdmissionScope::Shared);
        assert_eq!(
            slots_of(&shared, 33),
            68,
            "SoftHSM admitted whole: {label:?}"
        );
        assert_eq!(
            slots_of(&shared, 32),
            68,
            "p11-kit-trust admitted: {label:?}"
        );
        // Route A: shared scope is published-only too — the closure
        // takes no slots in any discovery order, even after settling.
        assert_eq!(
            slots_of(&shared, 31),
            0,
            "shared closure published-only ({tables} unused): {label:?}"
        );
        let refusal = refusal_of(&shared, P11_KIT).expect("gap reported");
        assert!(
            is_closure_awaiting_publication(&refusal.reason),
            "{:?}",
            refusal.reason
        );
        let settled = shared.rebuild_from_sources(&modules, &[], &PinnedObjects::empty());
        assert_eq!(
            slots_of(&settled, 31),
            0,
            "shared closure stays published-only: {label:?}"
        );
        assert!(
            refusal_of(&settled, P11_KIT)
                .is_some_and(|gap| is_closure_awaiting_publication(&gap.reason)),
            "still awaiting publication: {label:?}"
        );
    }
}

/// Route A: shared scope admits only published tables for a
/// late-start closure array. Backends attach exactly as before; the
/// unpublished layer carries the awaiting-publication gap.
#[test]
fn shared_scope_keeps_late_start_closure_published_only_behind_backends() {
    let p11_kit = provider_with_tables(31, P11_KIT, 64, 103, false);
    let trust = provider_with_tables(32, TRUST, 1, 68, false);
    let softhsm = provider_with_tables(33, SOFTHSM, 1, 68, false);
    let mixed = [p11_kit, trust, softhsm];
    let shared = scoped_plan(&mixed, AdmissionScope::Shared);
    // 136 in use: default stops 2 tables short of the reserve, wide
    // stops at the K4 per-object cap — the same prefix named scope
    // admits under each profile.
    let tables = if cfg!(feature = "wide-detailed-2112") {
        4
    } else {
        2
    };

    assert_eq!(shared.admission_scope(), AdmissionScope::Shared);
    assert_eq!(slots_of(&shared, 32), 68, "p11-kit-trust admitted whole");
    assert_eq!(slots_of(&shared, 33), 68, "SoftHSM admitted whole");
    assert_eq!(
        slots_of(&shared, 31),
        0,
        "shared closure published-only ({tables} tables unused)"
    );
    let refusal = refusal_of(&shared, P11_KIT).expect("gap reported");
    assert!(
        is_closure_awaiting_publication(&refusal.reason),
        "{}",
        refusal.reason
    );
}

/// Healthy twin: a shared-scope closure array whose complete target
/// union fits one standard function list is still admitted whole
/// beside a provider, with no gap — the bounded whole (unnamed,
/// already-loaded, no provider loss ahead).
#[test]
fn shared_scope_admits_a_small_closure_array_whole_beside_a_provider() {
    let family = provider_with_tables(41, "/opt/small-closure.so", 5, 3, false);
    let sidecar = provider_with_tables(42, "/opt/sidecar.so", 1, 68, false);
    let shared = scoped_plan(&[family, sidecar], AdmissionScope::Shared);

    assert_eq!(slots_of(&shared, 42), 68, "provider admitted first");
    assert_eq!(
        slots_of(&shared, 41),
        15,
        "closure admitted whole, not a prefix"
    );
    assert_eq!(shared.uncorroborated_candidates, 0);
    assert!(
        shared.modules_skipped.is_empty(),
        "whole admission carries no gap: {:?}",
        shared.modules_skipped
    );
}

/// Named scope defers a proxy closure array behind real providers: a
/// heuristic backend admitted in every discovery order, and the
/// Detailed closure attaches only published tables (none here).
#[test]
fn named_scope_admits_a_heuristic_provider_ahead_of_a_proxy_closure_array() {
    let p11_kit = provider_with_tables(31, P11_KIT, 64, 103, false);
    let trust = provider_with_tables(32, TRUST, 1, 68, false);
    for modules in [&[p11_kit.clone(), trust.clone()], &[trust, p11_kit]] {
        let named = scoped_plan(modules, AdmissionScope::Named);
        let label: Vec<_> = modules.iter().map(|module| module.object.0).collect();

        assert_eq!(named.admission_scope(), AdmissionScope::Named);
        assert_eq!(
            slots_of(&named, 32),
            68,
            "the backend is admitted: {label:?}"
        );
        assert_eq!(
            slots_of(&named, 31),
            0,
            "published-only after the backend: {label:?}"
        );
        let refusal = refusal_of(&named, P11_KIT).expect("gap reported");
        assert!(
            is_closure_awaiting_publication(&refusal.reason),
            "{}",
            refusal.reason
        );
        assert_eq!(
            named.uncorroborated_candidates, 64,
            "every unpublished template is evidence, never slots: {label:?}"
        );
    }
}

/// The corroborated twin: a backend with publication evidence is admitted
/// ahead of the closure array too, in every discovery order; the
/// Detailed closure attaches only published tables (none here).
#[test]
fn named_scope_admits_a_corroborated_provider_ahead_of_a_proxy_closure_array() {
    let p11_kit = provider_with_tables(31, P11_KIT, 64, 103, false);
    let trust = provider_with_tables(32, TRUST, 1, 68, true);
    for modules in [&[p11_kit.clone(), trust.clone()], &[trust, p11_kit]] {
        let named = scoped_plan(modules, AdmissionScope::Named);
        let label: Vec<_> = modules.iter().map(|module| module.object.0).collect();

        assert_eq!(slots_of(&named, 32), 68, "corroborated backend: {label:?}");
        assert_eq!(
            slots_of(&named, 31),
            0,
            "published-only after the backend: {label:?}"
        );
        let refusal = refusal_of(&named, P11_KIT).expect("gap: {label:?}");
        assert!(
            is_closure_awaiting_publication(&refusal.reason),
            "{}",
            refusal.reason
        );
    }
}

/// The live `trust list` shape: the closure family, p11-kit-trust and
/// SoftHSM, all heuristic. Both backends are admitted in every discovery
/// order; the Detailed closure attaches only published tables (none
/// here), so it takes no room beside them.
#[test]
fn named_scope_admits_both_backends_ahead_of_a_proxy_closure_array() {
    let p11_kit = provider_with_tables(31, P11_KIT, 64, 103, false);
    let trust = provider_with_tables(32, TRUST, 1, 68, false);
    let softhsm = provider_with_tables(33, SOFTHSM, 1, 68, false);
    let orders = [
        [&p11_kit, &trust, &softhsm],
        [&p11_kit, &softhsm, &trust],
        [&trust, &p11_kit, &softhsm],
        [&trust, &softhsm, &p11_kit],
        [&softhsm, &p11_kit, &trust],
        [&softhsm, &trust, &p11_kit],
    ];
    for order in orders {
        let modules: Vec<_> = order.into_iter().cloned().collect();
        let named = scoped_plan(&modules, AdmissionScope::Named);
        let label: Vec<_> = modules.iter().map(|module| module.object.0).collect();

        assert_eq!(slots_of(&named, 32), 68, "p11-kit-trust: {label:?}");
        assert_eq!(slots_of(&named, 33), 68, "SoftHSM: {label:?}");
        assert_eq!(
            slots_of(&named, 31),
            0,
            "published-only after backends: {label:?}"
        );
        assert_eq!(named.modules_skipped.len(), 1, "{label:?}");
        let refusal = refusal_of(&named, P11_KIT).expect("gap: {label:?}");
        assert!(
            is_closure_awaiting_publication(&refusal.reason),
            "{}",
            refusal.reason
        );
    }
}

/// Route A (publication-driven admission): a Detailed forwarding
/// layer attaches only the tables a live return actually published,
/// in every scope and arrival order. Unpublished templates take no
/// slots and never crowd out the backend beside them; the layer
/// reads as awaiting publication, never as a prefix or whole.
#[test]
fn detailed_closure_array_attaches_only_published_tables() {
    let backend = provider_with_tables(32, TRUST, 1, 68, false);
    for scope in [AdmissionScope::Named, AdmissionScope::Shared] {
        let unpublished = provider_with_tables(31, P11_KIT, 64, 103, false);
        let plan = scoped_plan(&[unpublished, backend.clone()], scope);
        assert_eq!(slots_of(&plan, 32), 68, "backend whole: {scope:?}");
        assert_eq!(slots_of(&plan, 31), 0, "no heuristic slots: {scope:?}");
        let refusal = refusal_of(&plan, P11_KIT).expect("named gap: {scope:?}");
        assert!(
            is_closure_awaiting_publication(&refusal.reason),
            "awaiting publication, not a prefix: {}",
            refusal.reason
        );
    }
    // One published table attaches exactly its own endpoints; the
    // other 63 templates stay unattached.
    let mut published = provider_with_tables(31, P11_KIT, 64, 3, false);
    published.scanned.tables[0].live_return = true;
    let plan = scoped_plan(&[published, backend], AdmissionScope::Named);
    assert_eq!(slots_of(&plan, 32), 68, "backend whole beside published");
    assert_eq!(slots_of(&plan, 31), 3, "only the published table attaches");
}

/// A small closure family is still a closure array — five lookalike
/// tables never take a strongest-four prefix — but whole admission
/// needs a provider beside it in the first plan (PA-9/C1): alone it is
/// refused whole even though it would fit, beside a provider it is
/// admitted whole.
#[test]
fn named_scope_admits_a_small_closure_array_whole_only_beside_a_provider() {
    let family = provider_with_tables(41, "/opt/small-closure.so", 5, 3, false);
    let sidecar = provider_with_tables(42, "/opt/sidecar.so", 1, 68, false);

    let alone = scoped_plan(std::slice::from_ref(&family), AdmissionScope::Named);
    assert_eq!(slots_of(&alone, 41), 0, "alone takes no whole, no prefix");
    assert!(
        refusal_of(&alone, "/opt/small-closure.so").is_some(),
        "alone is refused whole, never silent: {:?}",
        alone.modules_skipped
    );

    let beside = scoped_plan(&[family, sidecar], AdmissionScope::Named);
    assert_eq!(slots_of(&beside, 42), 68, "provider admitted first");
    assert_eq!(slots_of(&beside, 41), 15, "admitted whole, not a K4 prefix");
    assert_eq!(beside.uncorroborated_candidates, 0);
    assert!(beside.modules_skipped.is_empty());
}

/// Bounded-whole ceiling twin: a 105-target unnamed layer beside a
/// provider is one target over a standard function list, so it stays
/// published-only (awaiting publication) instead of admitting whole.
#[test]
fn named_scope_keeps_105_target_closure_published_only_beside_a_provider() {
    let family = provider_with_tables(41, "/opt/small-closure.so", 5, 21, false);
    let sidecar = provider_with_tables(42, "/opt/sidecar.so", 1, 68, false);
    let beside = scoped_plan(&[family, sidecar], AdmissionScope::Named);

    assert_eq!(slots_of(&beside, 42), 68, "provider admitted first");
    assert_eq!(
        slots_of(&beside, 41),
        0,
        "105 targets exceed the bounded whole"
    );
    assert_eq!(beside.uncorroborated_candidates, 5);
    let refusal = refusal_of(&beside, "/opt/small-closure.so").expect("gap reported");
    assert!(
        is_closure_awaiting_publication(&refusal.reason),
        "{}",
        refusal.reason
    );
}

/// Bounded-whole loss twin: a fitting unnamed layer behind a refused
/// provider admits nothing whole — a provider loss ahead blocks the
/// bounded whole like it blocks the prefix.
#[test]
fn named_scope_refuses_small_closure_whole_when_a_provider_is_refused() {
    let filled = MAX_SLOTS as usize - 135;
    let filler = provider_with_tables(50, "/opt/filler.so", 1, filled, true);
    let trust = provider_with_tables(32, TRUST, 1, 68, false);
    let crowded = provider_with_tables(33, SOFTHSM, 1, 68, false);
    let family = provider_with_tables(41, "/opt/small-closure.so", 5, 3, false);
    let modules = [filler, trust, crowded, family];
    let named = scoped_plan(&modules, AdmissionScope::Named);

    assert_eq!(slots_of(&named, 50), filled);
    assert_eq!(slots_of(&named, 32), 68);
    assert_eq!(slots_of(&named, 33), 0, "provider crowded out");
    assert_eq!(slots_of(&named, 41), 0, "no whole behind a loss");
    assert!(refusal_of(&named, SOFTHSM).is_some());
    let refusal = refusal_of(&named, "/opt/small-closure.so").expect("closure gap reported");
    assert!(
        is_closure_awaiting_publication(&refusal.reason),
        "published-only behind a refused provider: {}",
        refusal.reason
    );
    assert!(
        !refusal.reason.contains("--module"),
        "published-only refusal names no module remedy: {}",
        refusal.reason
    );
}

/// Part 0: a closure array is refused whole when a real provider was
/// refused ahead of it — leftover room goes to providers first, and a
/// prefix behind a loss would hide the crowding. (Closure-alone prefix
/// is pinned by `named_scope_admits_closure_prefix_when_no_provider_competes`.)
#[test]
fn named_scope_refuses_closure_whole_when_a_provider_is_refused() {
    let filled = MAX_SLOTS as usize - 135;
    let filler = provider_with_tables(50, "/opt/filler.so", 1, filled, true);
    let trust = provider_with_tables(32, TRUST, 1, 68, false);
    let crowded = provider_with_tables(33, SOFTHSM, 1, 68, false);
    let p11_kit = provider_with_tables(31, P11_KIT, 64, 103, false);
    let modules = [filler, trust, crowded, p11_kit];
    let named = scoped_plan(&modules, AdmissionScope::Named);

    assert_eq!(slots_of(&named, 50), filled);
    assert_eq!(slots_of(&named, 32), 68);
    assert_eq!(slots_of(&named, 33), 0, "provider crowded out");
    assert_eq!(slots_of(&named, 31), 0, "no prefix behind a loss");
    assert!(refusal_of(&named, SOFTHSM).is_some());
    let refusal = refusal_of(&named, P11_KIT).expect("closure gap reported");
    assert!(
        is_closure_awaiting_publication(&refusal.reason),
        "published-only beside a refused provider: {}",
        refusal.reason
    );
    assert!(
        !refusal.reason.contains("--module"),
        "published-only refusal names no module remedy: {}",
        refusal.reason
    );
}

/// F1 quiescence plus reserve, the reviewer's two-step rebuild: a
/// closure-first pass, then `[closure, trust, softhsm]`. Both backends
/// are admitted in every provider order; the closure alone in the first
/// plan takes no prefix (PA-9/C1), so nothing is held against them.
#[test]
fn closure_first_rebuild_admits_both_backends_in_every_provider_order() {
    let p11_kit = provider_with_tables(31, P11_KIT, 64, 103, false);
    let trust = provider_with_tables(32, TRUST, 1, 68, false);
    let softhsm = provider_with_tables(33, SOFTHSM, 1, 68, false);
    let first = scoped_plan(std::slice::from_ref(&p11_kit), AdmissionScope::Named);
    assert_eq!(slots_of(&first, 31), 0, "closure alone takes no prefix");
    let orders = [
        [&p11_kit, &trust, &softhsm],
        [&p11_kit, &softhsm, &trust],
        [&trust, &p11_kit, &softhsm],
        [&trust, &softhsm, &p11_kit],
        [&softhsm, &p11_kit, &trust],
        [&softhsm, &trust, &p11_kit],
    ];
    for order in orders {
        let modules: Vec<_> = order.into_iter().cloned().collect();
        let rebuilt = first.rebuild_from_sources(&modules, &[], &PinnedObjects::empty());
        let label: Vec<_> = modules.iter().map(|module| module.object.0).collect();

        assert_eq!(slots_of(&rebuilt, 32), 68, "p11-kit-trust: {label:?}");
        assert_eq!(slots_of(&rebuilt, 33), 68, "SoftHSM: {label:?}");
        assert_eq!(
            slots_of(&rebuilt, 31),
            0,
            "closure alone in the first plan never prefixes: {label:?}"
        );
        assert!(
            refusal_of(&rebuilt, P11_KIT).is_some(),
            "closure refused whole, never silent: {label:?}"
        );
    }
}

/// Route A: a Detailed closure takes no slots at all (published-only),
/// so a provider arriving later always fits beside it.
#[test]
fn published_only_closure_leaves_room_for_a_later_provider() {
    let p11_kit = provider_with_tables(31, P11_KIT, 64, 103, false);
    let trust = provider_with_tables(32, TRUST, 1, 68, false);
    let softhsm = provider_with_tables(33, SOFTHSM, 1, 68, false);
    let first = scoped_plan(&[p11_kit.clone(), trust.clone()], AdmissionScope::Named);

    assert_eq!(slots_of(&first, 32), 68, "provider admitted first");
    assert_eq!(slots_of(&first, 31), 0, "published-only takes no slots");
    let refusal = refusal_of(&first, P11_KIT).expect("gap reported");
    assert!(
        is_closure_awaiting_publication(&refusal.reason),
        "{}",
        refusal.reason
    );

    let rebuilt =
        first.rebuild_from_sources(&[p11_kit, trust, softhsm], &[], &PinnedObjects::empty());
    assert_eq!(slots_of(&rebuilt, 33), 68, "later provider fits");
    assert_eq!(slots_of(&rebuilt, 31), 0, "still published-only");
}

/// PA-5 C1: a mid-capture closure never takes a heuristic prefix, even
/// after the set settles. The provider is admitted at once; the closure
/// stays refused whole (no published tables here), never silent.
#[test]
fn closure_waits_one_pass_while_providers_are_still_arriving() {
    let p11_kit = provider_with_tables(31, P11_KIT, 64, 103, false);
    let trust = provider_with_tables(32, TRUST, 1, 68, false);
    let empty = scoped_plan(&[], AdmissionScope::Named);
    let arriving = empty.rebuild_from_sources(
        &[p11_kit.clone(), trust.clone()],
        &[],
        &PinnedObjects::empty(),
    );

    assert_eq!(slots_of(&arriving, 32), 68, "new provider admitted at once");
    assert_eq!(
        slots_of(&arriving, 31),
        0,
        "mid-capture closure takes no prefix"
    );
    assert!(
        refusal_of(&arriving, P11_KIT).is_some(),
        "closure refused whole, never silent"
    );

    let settled = arriving.rebuild_from_sources(&[p11_kit, trust], &[], &PinnedObjects::empty());
    assert_eq!(slots_of(&settled, 32), 68);
    assert_eq!(
        slots_of(&settled, 31),
        0,
        "mid-capture closure never prefixes, even settled"
    );
    assert!(
        refusal_of(&settled, P11_KIT).is_some(),
        "whole refusal persists, never a prefix"
    );
}

/// Route A: with no prefix taking room, a later provider that fits
/// beside the first is admitted — the crowding the prefix caused is
/// gone, and the closure still takes nothing.
#[test]
fn later_provider_fits_beside_published_only_closure() {
    let p11_kit = provider_with_tables(31, P11_KIT, 64, 103, false);
    let small = provider_with_tables(32, "/opt/small.so", 1, 68, false);
    let big = provider_with_tables(33, "/opt/big.so", 1, 250, false);
    let first = scoped_plan(&[p11_kit.clone(), small.clone()], AdmissionScope::Named);
    assert_eq!(slots_of(&first, 32), 68, "provider admitted first");
    assert_eq!(slots_of(&first, 31), 0, "published-only immediate");
    let rebuilt = first.rebuild_from_sources(&[p11_kit, small, big], &[], &PinnedObjects::empty());

    assert_eq!(slots_of(&rebuilt, 33), 250, "later provider now fits");
    assert_eq!(slots_of(&rebuilt, 31), 0, "closure still takes nothing");
}

/// Route A: only the publication-authorized table of a closure
/// attaches; its heuristic templates are counted as uncorroborated
/// evidence, never slots. No prefix partial is reported — but an
/// already-loaded unnamed layer that spills unpublished templates
/// names its covered tables as a published-only partial, never
/// silent: templates handed out before the capture started can
/// still be called.
#[test]
fn closure_attaches_only_its_authorized_table_with_published_only_partial() {
    let filler = provider_with_tables(50, "/opt/filler.so", 1, 200, true);
    let mut closure = provider_with_tables(31, P11_KIT, 65, 68, false);
    closure.scanned.tables[64].live_return = true;
    let first = scoped_plan(&[filler, closure], AdmissionScope::Named);

    assert_eq!(slots_of(&first, 50), 200);
    assert_eq!(slots_of(&first, 31), 68, "only the authorized table");
    assert_eq!(
        first.uncorroborated_candidates, 64,
        "64 heuristic templates are evidence only"
    );
    let partial = refusal_of(&first, P11_KIT).expect("published-only partial reported");
    assert!(
        partial.reason.contains("1 of 65 template tables attached")
            && partial
                .reason
                .contains("calls through the others are not counted"),
        "{}",
        partial.reason
    );
    assert!(
        is_closure_array_prefix(&partial.reason),
        "partial renders partially covered: {}",
        partial.reason
    );
}

/// Route A: an authorized table attaches while every heuristic
/// template stays evidence only. An already-loaded unnamed layer
/// reports its covered table ("1 of 65"), never a "0 of M"
/// partial: a pass that attaches nothing refuses whole instead.
#[test]
fn published_only_closure_never_reports_zero_of_m_as_partial() {
    use crate::discovery::scan::{ScannedEntry, ScannedTable};

    let filler = provider_with_tables(50, "/opt/filler.so", 1, 250, true);
    // 64 heuristic templates too big to fit beside the filler under
    // either ceiling, plus one authorized table that still fits.
    let mut closure = provider_with_tables(31, P11_KIT, 64, 200, false);
    let key = scanned_key(PinnedObjectId(31));
    closure.scanned.tables.push(ScannedTable {
        version: (2, 40),
        walk: "full",
        entries: (0..68)
            .map(|entry| ScannedEntry {
                name: "C_Sign",
                object: key,
                object_path: P11_KIT.into(),
                file_offset: ((64 * 200 + entry) * 8) as u64,
            })
            .collect(),
        null_entries: vec![],
        unpinned: vec![],
        address: 0x10_0000 + 64 * 0x1000,
        file_offset: Some(64 * 0x1000),
        live_return: true,
        manifest_supported: false,
        extension_impossible: false,
    });
    closure.entry_objects.push(vec![closure.object; 68]);
    closure.forward_verified.push(vec![false; 68]);
    let first = scoped_plan(&[filler, closure], AdmissionScope::Named);

    assert_eq!(slots_of(&first, 50), 250);
    assert_eq!(
        slots_of(&first, 31),
        68,
        "only the authorized table attaches"
    );
    let partial = refusal_of(&first, P11_KIT).expect("published-only partial reported");
    assert!(
        partial.reason.contains("1 of 65 template tables attached")
            && partial
                .reason
                .contains("calls through the others are not counted"),
        "{}",
        partial.reason
    );
    assert!(
        !partial.reason.contains("0 of "),
        "never a zero-covered partial: {}",
        partial.reason
    );
}

/// An already-loaded unnamed closure with one published table and
/// spilled unpublished templates names its covered table — "1 of
/// 64 template tables attached" — instead of staying silent:
/// templates handed out before the capture started can still be
/// called. Slots, spill and the typed kind keep their Route A
/// values; only the gap record is new.
#[test]
fn already_loaded_unnamed_closure_reports_published_only_partial() {
    let sidecar = provider_with_tables(32, "/opt/sidecar.so", 1, 1, false);
    let mut closure = provider_with_tables(31, P11_KIT, 64, 104, false);
    closure.scanned.tables[63].live_return = true;
    let first = scoped_plan(&[sidecar, closure], AdmissionScope::Named);

    assert_eq!(slots_of(&first, 32), 1, "sidecar provider beside");
    assert_eq!(slots_of(&first, 31), 104, "only the published table");
    assert_eq!(
        first.uncorroborated_candidates, 63,
        "63 unpublished templates are evidence only"
    );
    let partial = refusal_of(&first, P11_KIT).expect("published-only partial reported");
    assert!(
        partial.reason.contains("1 of 64 template tables attached")
            && partial
                .reason
                .contains("calls through the others are not counted"),
        "{}",
        partial.reason
    );
    assert!(
        is_closure_array_prefix(&partial.reason),
        "partial renders partially covered: {}",
        partial.reason
    );
    let kind = first
        .refused_modules_typed()
        .find(|(object, _, _)| object.0 == 31)
        .map(|(_, _, kind)| kind);
    assert_eq!(kind, Some(RefusalKind::ClosurePrefix));
}

/// Boundary: a mid-capture unnamed closure (alone in the first
/// plan) that spills unpublished templates reports no partial —
/// its templates were not handed out before the capture started,
/// so only the already-loaded spill is a gap.
#[test]
fn mid_capture_unnamed_closure_spills_without_a_partial() {
    let mut closure = provider_with_tables(31, P11_KIT, 64, 104, false);
    closure.scanned.tables[63].live_return = true;
    let first = scoped_plan(std::slice::from_ref(&closure), AdmissionScope::Named);

    assert_eq!(slots_of(&first, 31), 104, "only the published table");
    assert_eq!(
        first.uncorroborated_candidates, 63,
        "63 unpublished templates are evidence only"
    );
    assert!(
        refusal_of(&first, P11_KIT).is_none(),
        "no partial for a mid-capture spill: {:?}",
        first.modules_skipped
    );
}

/// Boundary: a named closure whose prefix is blocked by a refused
/// provider ahead of it falls through to published-only with spill —
/// and stays silent. The partial gap is briefed unnamed-only, so the
/// named layer's covered table is not a gap. Every other gate
/// conjunct holds here (a published-only pass, late start via the
/// admitted sidecar, 63 spilled templates), pinning `!closure_named`.
#[test]
fn named_closure_falling_through_to_published_only_stays_silent() {
    let sidecar = provider_with_tables(32, "/opt/sidecar.so", 1, 1, false);
    let big = provider_with_tables(33, "/opt/big.so", 1, MAX_SLOTS as usize + 88, false);
    let mut closure = provider_with_tables(31, P11_KIT, 64, 103, false);
    closure.scanned.module_hint = Some(std::path::PathBuf::from(P11_KIT));
    closure.scanned.tables[63].live_return = true;
    let first = scoped_plan(&[sidecar, big, closure], AdmissionScope::Named);

    assert_eq!(slots_of(&first, 32), 1, "sidecar provider beside");
    assert_eq!(slots_of(&first, 33), 0, "oversized provider refused");
    assert_eq!(slots_of(&first, 31), 103, "only the published table");
    assert_eq!(
        first.uncorroborated_candidates, 63,
        "63 unpublished templates are evidence only"
    );
    assert!(
        refusal_of(&first, "/opt/big.so").is_some(),
        "the loss ahead is what blocks the prefix: {:?}",
        first.modules_skipped
    );
    assert!(
        refusal_of(&first, P11_KIT).is_none(),
        "no partial for a named fall-through: {:?}",
        first.modules_skipped
    );
    assert_eq!(
        first.modules_skipped.len(),
        1,
        "only the big provider's whole refusal: {:?}",
        first.modules_skipped
    );
}

/// Boundary: an already-loaded unnamed closure that re-admits every
/// table — kept endpoints re-attached in the kept-only retry after a
/// refused growth, nothing spilled — reports no partial. A first-pass
/// published-only closure always spills (the classifier only routes
/// modules with more than four unresolved tables here), so full
/// re-admission is the only no-spill shape; it must never read as an
/// "M of M" gap. Pins the spill conjunct.
#[test]
fn already_loaded_unnamed_closure_readmitting_every_table_reports_no_partial() {
    let sidecar = provider_with_tables(32, "/opt/sidecar.so", 1, 1, false);
    let mut named = provider_with_tables(31, P11_KIT, 64, 3, false);
    named.scanned.module_hint = Some(std::path::PathBuf::from(P11_KIT));
    let first = scoped_plan(&[sidecar, named], AdmissionScope::Named);
    assert_eq!(slots_of(&first, 31), 192, "every table attached whole");
    assert!(
        first.modules_skipped.is_empty(),
        "whole admission names no gap: {:?}",
        first.modules_skipped
    );

    let sidecar = provider_with_tables(32, "/opt/sidecar.so", 1, 1, false);
    let unnamed = provider_with_tables(31, P11_KIT, 64, 3, false);
    let rebuilt = first.rebuild_from_sources(&[sidecar, unnamed], &[], &PinnedObjects::empty());
    assert_eq!(slots_of(&rebuilt, 32), 1, "sidecar kept");
    assert_eq!(slots_of(&rebuilt, 31), 192, "every kept table re-admitted");
    assert_eq!(
        rebuilt.uncorroborated_candidates, 0,
        "nothing spilled in the kept-only retry"
    );
    assert!(
        refusal_of(&rebuilt, P11_KIT).is_none(),
        "no M-of-M partial for a full re-admission: {:?}",
        rebuilt.modules_skipped
    );
    assert!(
        rebuilt.modules_skipped.is_empty(),
        "no gap record at all: {:?}",
        rebuilt.modules_skipped
    );
}

/// Route A: with no prefix holding room, a provider's later growth
/// is admitted whole instead of omitted behind the closure.
#[test]
fn provider_growth_admitted_whole_beside_published_only_closure() {
    let p11_kit = provider_with_tables(31, P11_KIT, 64, 103, false);
    let small = provider_with_tables(32, "/opt/small.so", 1, 68, false);
    let first = scoped_plan(&[p11_kit.clone(), small.clone()], AdmissionScope::Named);
    assert_eq!(slots_of(&first, 32), 68);
    assert_eq!(slots_of(&first, 31), 0, "published-only immediate");
    let settled = first.rebuild_from_sources(&[p11_kit, small], &[], &PinnedObjects::empty());
    assert_eq!(slots_of(&settled, 31), 0, "still published-only");
    let grown = provider_with_tables(32, "/opt/small.so", 1, 250, false);
    let closure = provider_with_tables(31, P11_KIT, 64, 103, false);
    let rebuilt = settled.rebuild_from_sources(&[closure, grown], &[], &PinnedObjects::empty());
    assert_eq!(slots_of(&rebuilt, 32), 250, "growth admitted whole");
    assert_eq!(slots_of(&rebuilt, 31), 0, "closure still takes nothing");
    assert!(refusal_of(&rebuilt, "/opt/small.so").is_none());
}

/// Remote-client exception: an operator-named closure array alone
/// keeps its leading-templates prefix (the p11-kit remote client
/// counts through its attached templates once named with
/// `--module`; its published table races any export probe).
#[test]
fn named_scope_admits_closure_prefix_when_no_provider_competes() {
    let mut p11_kit = provider_with_tables(31, P11_KIT, 64, 103, false);
    p11_kit.scanned.module_hint = Some(std::path::PathBuf::from(P11_KIT));
    let named = scoped_plan(std::slice::from_ref(&p11_kit), AdmissionScope::Named);

    let tables = named_closure_prefix_tables();
    assert_eq!(
        slots_of(&named, 31),
        tables * 103,
        "leading-templates prefix"
    );
    assert_eq!(named.modules_skipped.len(), 1);
    let partial = refusal_of(&named, P11_KIT).expect("prefix partial reported");
    assert!(
        partial
            .reason
            .contains(&format!("{tables} of 64 template tables attached")),
        "{}",
        partial.reason
    );
}

/// Healthy control: a named-scope single provider with no closure family
/// is admitted exactly as before.
#[test]
fn named_scope_single_provider_without_a_closure_family_is_unchanged() {
    let trust = provider_with_tables(32, TRUST, 1, 68, false);
    let named = scoped_plan(std::slice::from_ref(&trust), AdmissionScope::Named);

    assert_eq!(slots_of(&named, 32), 68);
    assert_eq!(named.uncorroborated_candidates, 0);
    assert!(named.modules_skipped.is_empty());
}

/// JK-22a: a corroborated provider that also decodes two heuristic
/// lookalikes gets a prefix in both scopes (its published table plus
/// one heuristic table, the other spilled). The named-scope K4 prefix
/// carries no gap record; the shared-scope prefix carries a named
/// `provider_prefix` partial gap with needed versus attached endpoints.
/// A corroborated module is not held out of the reserve in either case.
#[test]
fn shared_scope_admits_a_provider_prefix_with_a_named_gap() {
    let filled = MAX_SLOTS as usize - 112;
    let filler = provider_with_tables(51, "/opt/filler.so", 1, filled, true);
    let mut mixed = provider_with_tables(52, "/opt/mixed.so", 3, 50, false);
    mixed.scanned.tables[0].live_return = true;
    let modules = [filler, mixed];

    let named = scoped_plan(&modules, AdmissionScope::Named);
    assert_eq!(slots_of(&named, 52), 100, "named scope: a two-table prefix");
    assert_eq!(named.uncorroborated_candidates, 1);
    assert!(named.modules_skipped.is_empty());

    let shared = scoped_plan(&modules, AdmissionScope::Shared);
    assert_eq!(slots_of(&shared, 51), filled);
    assert_eq!(
        slots_of(&shared, 52),
        100,
        "shared scope: the same two-table prefix, never zero"
    );
    let partial = refusal_of(&shared, "/opt/mixed.so").expect("prefix partial");
    assert!(
        partial.reason.contains("100 of 150 endpoints attached")
            && partial.reason.contains("(provider_prefix)"),
        "{}",
        partial.reason
    );
    assert!(
        !partial.reason.contains("are reserved"),
        "a corroborated module is not held out of the reserve: {}",
        partial.reason
    );
}

/// JK-22a: a shared-scope provider whose whole union does not fit but
/// whose leading tables do is admitted on that prefix — never refused
/// whole — with a named `provider_prefix` partial gap stating needed
/// versus attached endpoints. Whole refusal stays only for a provider
/// whose strongest table does not fit within its reserve-aware budget,
/// or whose corroborated (published) tables together do not fit.
#[test]
fn shared_scope_admits_a_provider_prefix_when_whole_does_not_fit() {
    let filled = MAX_SLOTS as usize - 112;
    let filler = provider_with_tables(51, "/opt/filler.so", 1, filled, true);
    let mut mixed = provider_with_tables(52, "/opt/mixed.so", 3, 50, false);
    mixed.scanned.tables[0].live_return = true;
    let shared = scoped_plan(&[filler, mixed], AdmissionScope::Shared);

    assert_eq!(slots_of(&shared, 51), filled, "filler admitted whole");
    // 112 free: whole (150) does not fit, but the published table plus
    // one heuristic table (100) does; the third spills.
    assert_eq!(
        slots_of(&shared, 52),
        100,
        "shared provider takes the prefix that fits, never zero"
    );
    let partial = refusal_of(&shared, "/opt/mixed.so").expect("prefix partial reported");
    assert!(
        partial.reason.contains("100 of 150 endpoints attached"),
        "needed versus attached: {}",
        partial.reason
    );
    assert!(
        partial.reason.contains("(provider_prefix)"),
        "the remainder carries the named gap: {}",
        partial.reason
    );
    assert!(
        is_provider_prefix(&partial.reason),
        "recognized as a provider prefix: {}",
        partial.reason
    );
    assert!(
        !is_growth_omission(&partial.reason)
            && whole_refusal_needed_count(&partial.reason).is_none(),
        "neither a growth omission nor a whole refusal: {}",
        partial.reason
    );
}

/// The rc16 desktop census as merge inputs: host softokn 212 and
/// opensc 105 corroborated, snap softokn 212 corroborated, trust 68
/// and nssckbi 68 heuristic — one table each, inodes in decision
/// order. Shared by the refusal reproduction and its wide-build
/// sibling so the two assert over the same standing set.
fn desktop_census_modules() -> [ReconciledModule; 5] {
    [
        provider_with_tables(71, "/opt/libsoftokn3.so", 1, 212, true),
        provider_with_tables(72, "/opt/opensc-pkcs11.so", 1, 105, true),
        provider_with_tables(73, "/opt/snap-libsoftokn3.so", 1, 212, true),
        provider_with_tables(74, "/opt/p11-kit-trust.so", 1, 68, false),
        provider_with_tables(75, "/opt/libnssckbi.so", 1, 68, false),
    ]
}

/// Desktop census (rc16 runs #5/#6): host softokn 212 + opensc 105
/// are admitted and snap softokn 212, p11-kit-trust 68 and nssckbi
/// 68 are refused whole at the 512-slot budget — the reproduction
/// the attach-slot fix turns green via its wide-build sibling.
#[cfg(not(feature = "wide-detailed-2112"))]
#[test]
fn desktop_census_refuses_snap_softokn_and_trust_at_512() {
    let census = desktop_census_modules();
    for (module, class) in census.iter().zip([
        "corroborated",
        "corroborated",
        "corroborated",
        "heuristic",
        "heuristic",
    ]) {
        assert_eq!(
            classify_scanned_object(std::slice::from_ref(module)).0,
            class,
            "the deciding class of {}",
            module.scanned.path
        );
    }
    let plan = scoped_plan(&census, AdmissionScope::Shared);
    assert_eq!(slots_of(&plan, 71), 212, "host softokn admitted whole");
    assert_eq!(slots_of(&plan, 72), 105, "opensc admitted whole");
    assert_eq!(plan.slots.len(), 317, "317 in use, as in rc16");
    assert_eq!(plan.modules_skipped.len(), 3, "{:?}", plan.modules_skipped);
    for (path, needed) in [
        ("/opt/snap-libsoftokn3.so", 212),
        ("/opt/p11-kit-trust.so", 68),
        ("/opt/libnssckbi.so", 68),
    ] {
        let refusal = refusal_of(&plan, path).expect("a whole refusal");
        assert_eq!(
            whole_refusal_needed_count(&refusal.reason),
            Some(needed),
            "the complete fresh demand: {}",
            refusal.reason
        );
    }
    let trust = refusal_of(&plan, "/opt/p11-kit-trust.so").expect("trust refused");
    assert!(
        trust.reason.contains("are reserved"),
        "317 + 68 = 385 exceeds the 384 heuristic ceiling: {}",
        trust.reason
    );
}

/// Wide-build sibling of the desktop census: at the default
/// 2,112-slot budget every standing provider of the rc16 set is
/// admitted — 665 slots, no refusal.
#[cfg(feature = "wide-detailed-2112")]
#[test]
fn desktop_census_admits_every_provider_at_default_width() {
    let census = desktop_census_modules();
    let plan = scoped_plan(&census, AdmissionScope::Shared);
    assert_eq!(slots_of(&plan, 71), 212, "host softokn admitted whole");
    assert_eq!(slots_of(&plan, 72), 105, "opensc admitted whole");
    assert_eq!(slots_of(&plan, 73), 212, "snap softokn admitted whole");
    assert_eq!(slots_of(&plan, 74), 68, "trust admitted whole");
    assert_eq!(slots_of(&plan, 75), 68, "nssckbi admitted whole");
    assert_eq!(plan.slots.len(), 665, "the whole standing set fits");
    assert!(
        plan.modules_skipped.is_empty(),
        "no refusal at the wide budget: {:?}",
        plan.modules_skipped
    );
}

/// Fedora churn shape: opensc 105 + softhsm 68 stay while a 241-slot
/// file leaves; the rebuild carries 414 lifetime slots and refuses
/// p11-kit-trust 68 although the 173 active endpoints plus 68 would
/// fit — no retired slot is cleared for reuse here, and the different
/// path/identity forbids cross-file reclaim, so churn starves later
/// admissions. Only the 512 build can show it: the wide budget fits
/// 414 + 68 under its heuristic ceiling.
#[cfg(not(feature = "wide-detailed-2112"))]
#[test]
fn churn_retired_slots_starve_trust() {
    let opensc = provider_with_tables(81, "/opt/opensc-pkcs11.so", 1, 105, true);
    let softhsm = provider_with_tables(82, "/opt/libsofthsm2.so", 1, 68, true);
    let churn = provider_with_tables(83, "/opt/churn-pkcs11.so", 1, 241, true);
    let trust = provider_with_tables(84, "/opt/p11-kit-trust.so", 1, 68, false);
    let first = scoped_plan(
        &[opensc.clone(), softhsm.clone(), churn],
        AdmissionScope::Shared,
    );
    assert_eq!(first.slots.len(), 414, "opensc + softhsm + churn");
    let rebuilt =
        first.rebuild_from_sources(&[opensc, softhsm, trust], &[], &PinnedObjects::empty());
    assert_eq!(slots_of(&rebuilt, 81), 105, "opensc kept");
    assert_eq!(slots_of(&rebuilt, 82), 68, "softhsm kept");
    let refusal =
        refusal_of(&rebuilt, "/opt/p11-kit-trust.so").expect("trust refused by dead slots");
    assert_eq!(
        whole_refusal_needed_count(&refusal.reason),
        Some(68),
        "the complete fresh demand: {}",
        refusal.reason
    );
}

/// F2 RED twin (slot reclaim): same-file short-lived churn in a shared
/// capture must not starve a later exact table. Thirty-two generations
/// of the same 68-entry provider file (same ObjectKey, new pin IDs)
/// retire quiescent (revivable), then the exact table reappears on a
/// new pin for the same file. It must attach (reusing retired
/// indices), not refuse for dead slots. Covers both 512 and 2112
/// ceilings (8 and 32 generations fill them).
#[test]
fn slot_reclaim_same_file_churn_then_exact_shared() {
    let gen1 = provider_with_tables(82, "/opt/libsofthsm2.so", 1, 68, true);
    let mut plan = scoped_plan(std::slice::from_ref(&gen1), AdmissionScope::Shared);
    assert_eq!(plan.slots.len(), 68, "gen1 admits");
    plan.object_identities
        .insert(PinnedObjectId(82), test_identity(82, "sha-churn"));
    for generation in 1u32..32u32 {
        let rebuilt = plan.rebuild_from_sources(&[], &[], &PinnedObjects::empty());
        plan.extend_exact(rebuilt).unwrap();
        plan.revivable.clone_from(&plan.retired_keys);
        let mut churn = provider_with_tables(82, "/opt/libsofthsm2.so", 1, 68, true);
        let pin = PinnedObjectId(100 + generation);
        churn.object = pin;
        churn.entry_objects = vec![vec![pin; 68]];
        let identities = BTreeMap::from([(pin, test_identity(82, "sha-churn"))]);
        let rebuilt = plan.rebuild_from_sources_with_identities(
            std::slice::from_ref(&churn),
            &[],
            &identities,
        );
        plan.extend_exact(rebuilt).unwrap();
    }
    let rebuilt = plan.rebuild_from_sources(&[], &[], &PinnedObjects::empty());
    plan.extend_exact(rebuilt).unwrap();
    let live_objects: BTreeSet<_> = plan
        .slots
        .iter()
        .map(|slot| slot.object)
        .chain(plan.modules.iter().map(|module| module.object))
        .collect();
    assert!(
        plan.object_identities
            .keys()
            .all(|object| live_objects.contains(object)),
        "identities are bounded to live and retired cells"
    );
    let live_keys: BTreeSet<_> = plan.slots.iter().map(AttachKey::of).collect();
    assert!(
        plan.slot_ordinals.keys().all(|key| live_keys.contains(key)),
        "ordinals are bounded to live and retired cells"
    );
    plan.revivable.clone_from(&plan.retired_keys);
    let mut exact = provider_with_tables(82, "/opt/libsofthsm2.so", 1, 68, true);
    exact.object = PinnedObjectId(84);
    exact.entry_objects = vec![vec![PinnedObjectId(84); 68]];
    let identities = BTreeMap::from([(PinnedObjectId(84), test_identity(82, "sha-churn"))]);
    let rebuilt =
        plan.rebuild_from_sources_with_identities(std::slice::from_ref(&exact), &[], &identities);
    assert!(
        rebuilt.modules_skipped.is_empty(),
        "exact attaches after same-file churn (F2): {:?}",
        rebuilt.modules_skipped
    );
    assert_eq!(
        rebuilt
            .slots
            .iter()
            .filter(|slot| slot.object == PinnedObjectId(84))
            .count(),
        68,
        "exact gets 68 slots"
    );
    plan.extend_exact(rebuilt).unwrap();
    assert_eq!(
        plan.active_slot_count(),
        68,
        "exact active, calls countable"
    );
    assert_eq!(plan.module_ambiguous, 0, "one module owns the cells");
}

/// F2 companion RED (reserve): heuristic churn in a named capture must
/// leave the reserve for a later exact table. Thirty-two heuristic
/// generations (distinct files) retire, then the exact corroborated
/// table arrives. Covers both ceilings.
#[test]
fn slot_reclaim_heuristic_churn_named_leaves_reserve_for_exact() {
    let gen1 = provider_with_tables(85, "/opt/churn1.so", 1, 68, false);
    let mut plan = scoped_plan(std::slice::from_ref(&gen1), AdmissionScope::Named);
    assert_eq!(plan.slots.len(), 68, "gen1 heuristic admits");
    for generation in 1u32..32u32 {
        let rebuilt = plan.rebuild_from_sources(&[], &[], &PinnedObjects::empty());
        plan.extend_exact(rebuilt).unwrap();
        let churn = provider_with_tables(
            200 + generation,
            &format!("/opt/churn{generation}.so"),
            1,
            68,
            false,
        );
        let rebuilt =
            plan.rebuild_from_sources(std::slice::from_ref(&churn), &[], &PinnedObjects::empty());
        plan.extend_exact(rebuilt).unwrap();
    }
    let rebuilt = plan.rebuild_from_sources(&[], &[], &PinnedObjects::empty());
    plan.extend_exact(rebuilt).unwrap();
    let exact = provider_with_tables(82, "/opt/libsofthsm2.so", 1, 68, true);
    let rebuilt =
        plan.rebuild_from_sources(std::slice::from_ref(&exact), &[], &PinnedObjects::empty());
    assert!(
        rebuilt.modules_skipped.is_empty(),
        "exact admits after heuristic churn (reserve): {:?}",
        rebuilt.modules_skipped
    );
    assert_eq!(
        rebuilt
            .slots
            .iter()
            .filter(|slot| slot.object == PinnedObjectId(82))
            .count(),
        68,
        "exact gets 68 slots"
    );
}

/// I3: the named reserve arms on endpoints that departed, not on failed
/// attaches. A still-listed inactive endpoint is retried, so a provider
/// that fits the raw budget is admitted; once the departed keys leave the
/// discovery input, the reserve refuses a newcomer that would cross the
/// reserve-free ceiling.
#[test]
fn named_reserve_arms_on_departed_endpoints_not_failed_attaches() {
    let ceiling = MAX_SLOTS as usize - shared_scope_reserve(MAX_SLOTS as usize);
    let filler = provider_with_tables(51, "/opt/filler.so", 1, ceiling - 30, true);
    let busy = provider_with_tables(52, "/opt/busy.so", 1, 30, false);
    let mut plan = scoped_plan(&[filler.clone(), busy.clone()], AdmissionScope::Named);
    assert_eq!(plan.slots.len(), ceiling);
    for position in 0..plan.slots.len() {
        if plan.slots[position].object == PinnedObjectId(52) {
            plan.deactivate(position as u32);
        }
    }
    assert_eq!(plan.active_slot_count(), ceiling - 30);
    // Failed attaches: the 30 endpoints are still listed, so the reserve
    // is not armed and a newcomer that fits the raw budget is admitted.
    let late = provider_with_tables(53, "/opt/late.so", 1, 20, false);
    let rebuilt = plan.rebuild_from_sources(
        &[filler.clone(), busy.clone(), late.clone()],
        &[],
        &PinnedObjects::empty(),
    );
    assert!(
        rebuilt.modules_skipped.is_empty(),
        "a still-listed retry does not arm the reserve: {:?}",
        rebuilt.modules_skipped
    );
    assert_eq!(slots_of(&rebuilt, 53), 20, "the newcomer is admitted");
    plan.extend_exact(rebuilt).unwrap();
    // The busy provider departs: the next extend retires its endpoints
    // and remembers them as churn.
    let rebuilt = plan.rebuild_from_sources(
        &[filler.clone(), late.clone()],
        &[],
        &PinnedObjects::empty(),
    );
    plan.extend_exact(rebuilt).unwrap();
    assert_eq!(
        plan.retired_slots.len(),
        60,
        "the departure is remembered beside the failed-attach holes"
    );
    // Now a new heuristic provider crosses the reserve-free ceiling and
    // is refused whole with the named-reserve wording.
    let newcomer = provider_with_tables(54, "/opt/newcomer.so", 1, 40, false);
    let rebuilt =
        plan.rebuild_from_sources(&[filler, late, newcomer], &[], &PinnedObjects::empty());
    let skipped = refusal_of(&rebuilt, "/opt/newcomer.so").expect("reserve refusal");
    assert!(
        skipped.reason.contains("are reserved"),
        "the named reserve refuses the newcomer: {}",
        skipped.reason
    );
    plan.extend_exact(rebuilt).unwrap();
    assert_eq!(plan.active_slot_count(), ceiling - 30 + 20);
}

/// An already-admitted heuristic module keeps its active endpoints but
/// its *new* growth never enters the shared corroborated reserve. The
/// first plan fills the reserve-free ceiling exactly (1,574 corroborated
/// plus 10 heuristic = 1,584); a rescan that re-lists those 10 and adds
/// a 528-entry second table attaches only the kept 10. Without the
/// reserve on kept growth the module would consume the whole reserve and
/// reach MAX_SLOTS (2,112).
#[test]
fn slot_reclaim_shared_heuristic_growth_stays_out_of_reserve() {
    let capacity = MAX_SLOTS as usize;
    let reserve = shared_scope_reserve(MAX_SLOTS as usize);
    let ceiling = capacity - reserve;
    let filler = provider_with_tables(51, "/opt/filler.so", 1, ceiling - 10, true);
    let initial = provider_with_tables(52, "/opt/grown.so", 1, 10, false);
    let mut plan = scoped_plan(&[filler.clone(), initial], AdmissionScope::Shared);
    assert_eq!(
        plan.slots.len(),
        ceiling,
        "the first plan fills the reserve-free ceiling"
    );
    let mut grown = provider_with_tables(52, "/opt/grown.so", 2, 10, false);
    let growth: Vec<(&'static str, u32, u64)> = (0..reserve)
        .map(|entry| ("C_Sign", 52, 0x10_0000 + entry as u64 * 8))
        .collect();
    replace_table_targets(&mut grown, 1, &growth);
    let rebuilt = plan.rebuild_from_sources(&[filler, grown], &[], &PinnedObjects::empty());
    assert_eq!(
        rebuilt.slots.len(),
        ceiling,
        "heuristic kept-growth stays at capacity - reserve"
    );
    assert_eq!(
        slots_of(&rebuilt, 52),
        10,
        "the module keeps its already-admitted endpoints"
    );
    let omission = refusal_of(&rebuilt, "/opt/grown.so").expect("growth omission recorded");
    assert!(
        is_growth_omission(&omission.reason),
        "the reserve refusal is a growth omission: {}",
        omission.reason
    );
    assert_eq!(
        growth_omitted_count(&omission.reason),
        Some(reserve),
        "the whole new table is omitted: {}",
        omission.reason
    );
    let delta = plan.extend_exact(rebuilt).unwrap();
    assert_eq!(delta.new.len(), 0, "no fresh slot is minted");
    assert_eq!(plan.slots.len(), ceiling, "no slot burns into the reserve");
    assert_eq!(
        plan.active_slot_count(),
        ceiling,
        "every admitted endpoint stays active"
    );
}

/// Pin migration RED (coverage): same-file pin churn without quiescence
/// must not retire gap. Gen1 active (68, pin 82, same file), then Gen2
/// same file new pin (83, same ObjectKey/path/offsets/names) arrives with
/// Gen1 still active (no rebuild-empty retire, no revivable set — links
/// still attached, file-based shared). It must migrate in place (lifetime
/// stays 68, active 68, no retire/new delta, object IDs update to new pin,
/// counts continue), not retire+admit fresh (136 lifetime, 68 retire + 68
/// new, blind gap with detach/attach).
#[test]
fn slot_reclaim_pin_migration_same_file_no_gap() {
    let gen1 = provider_with_tables(82, "/opt/libsofthsm2.so", 1, 68, true);
    let mut plan = scoped_plan(std::slice::from_ref(&gen1), AdmissionScope::Shared);
    assert_eq!(plan.slots.len(), 68, "gen1 admits");
    assert_eq!(plan.active_slot_count(), 68, "gen1 active");
    plan.object_identities
        .insert(PinnedObjectId(82), test_identity(82, "sha-migrate"));
    let mut gen2 = provider_with_tables(82, "/opt/libsofthsm2.so", 1, 68, true);
    gen2.object = PinnedObjectId(83);
    gen2.entry_objects = vec![vec![PinnedObjectId(83); 68]];
    let identities = BTreeMap::from([(PinnedObjectId(83), test_identity(82, "sha-migrate"))]);
    let rebuilt =
        plan.rebuild_from_sources_with_identities(std::slice::from_ref(&gen2), &[], &identities);
    assert!(
        rebuilt.modules_skipped.is_empty(),
        "gen2 same-file admits: {:?}",
        rebuilt.modules_skipped
    );
    let delta = plan.extend_exact(rebuilt).unwrap();
    assert_eq!(delta.retire.len(), 0, "no retire gap on pin migration");
    assert_eq!(delta.new.len(), 0, "no fresh slots on pin migration");
    assert_eq!(plan.slots.len(), 68, "lifetime stays 68 via migration");
    assert_eq!(
        plan.active_slot_count(),
        68,
        "stays active, calls countable"
    );
    assert!(
        plan.slots
            .iter()
            .all(|slot| slot.object == PinnedObjectId(83)),
        "object IDs migrate to new pin"
    );
}

/// Semantic pin migration RED (coverage): same-file pin churn with semantic
/// slots (non-zero descriptors, authorized names) must migrate without false
/// ambiguity. Gen1 active semantic (68, pin 82, same file, descriptors 1),
/// then Gen2 same file new pin (83, same ObjectKey/path/offsets/names/
/// descriptors) arrives with Gen1 still active (no revivable, links still
/// attached). It must migrate in place (lifetime 68, active 68, no retire/new,
/// object IDs 83, module_ambiguous 0 via same-file stable IDs), not retire+admit
/// fresh (136 lifetime, 68+68 delta) due to fresh ModuleIds causing Ambiguous
/// on semantic descriptors.
#[test]
fn slot_reclaim_pin_migration_semantic_no_ambiguity() {
    let gen1 = provider_with_tables(82, "/opt/libsofthsm2.so", 1, 68, true);
    let mut plan = scoped_plan(std::slice::from_ref(&gen1), AdmissionScope::Shared);
    assert_eq!(plan.slots.len(), 68, "gen1 admits");
    plan.object_identities
        .insert(PinnedObjectId(82), test_identity(82, "sha-semantic"));
    let descriptor = crate::kinds::function_id("C_Sign").unwrap() + 1;
    let semantics = crate::kinds::DESCRIPTORS[descriptor as usize];
    for slot in &mut plan.slots {
        slot.descriptor_index = descriptor;
        slot.semantics = semantics;
        slot.semantic_authorized = true;
    }
    assert_eq!(plan.active_slot_count(), 68, "gen1 active semantic");
    let mut gen2 = provider_with_tables(82, "/opt/libsofthsm2.so", 1, 68, true);
    gen2.object = PinnedObjectId(83);
    gen2.entry_objects = vec![vec![PinnedObjectId(83); 68]];
    let identities = BTreeMap::from([(PinnedObjectId(83), test_identity(82, "sha-semantic"))]);
    let mut rebuilt =
        plan.rebuild_from_sources_with_identities(std::slice::from_ref(&gen2), &[], &identities);
    assert!(
        rebuilt.modules_skipped.is_empty(),
        "gen2 same-file admits: {:?}",
        rebuilt.modules_skipped
    );
    for slot in &mut rebuilt.slots {
        slot.descriptor_index = descriptor;
        slot.semantics = semantics;
        slot.semantic_authorized = true;
    }
    let delta = plan.extend_exact(rebuilt).unwrap();
    assert_eq!(delta.retire.len(), 0, "no retire gap on semantic migration");
    assert_eq!(delta.new.len(), 0, "no fresh slots on semantic migration");
    assert_eq!(plan.slots.len(), 68, "lifetime stays 68 via migration");
    assert_eq!(plan.active_slot_count(), 68, "stays active");
    assert_eq!(
        plan.module_ambiguous, 0,
        "no false ambiguity via stable IDs"
    );
    assert!(
        plan.slots
            .iter()
            .all(|slot| slot.object == PinnedObjectId(83)),
        "object IDs migrate to new pin"
    );
}

/// One retired cell may be reoccupied by exactly one returning target
/// per rebuild. Two pins of the same verified file arrive together
/// after the old generation retired: the first rides the retired
/// indices, the second is charged fresh (no aliasing, no overwritten
/// slot, no double-claimed position).
#[test]
fn slot_reclaim_never_claims_one_retired_cell_twice() {
    let gen1 = provider_with_tables(82, "/opt/libsofthsm2.so", 1, 68, true);
    let mut plan = scoped_plan(std::slice::from_ref(&gen1), AdmissionScope::Shared);
    plan.object_identities
        .insert(PinnedObjectId(82), test_identity(82, "sha-twin"));
    let rebuilt = plan.rebuild_from_sources(&[], &[], &PinnedObjects::empty());
    plan.extend_exact(rebuilt).unwrap();
    plan.revivable.clone_from(&plan.retired_keys);
    assert_eq!(plan.retired_slots.len(), 68, "the old generation retired");
    let mut first = provider_with_tables(82, "/opt/libsofthsm2.so", 1, 68, true);
    first.object = PinnedObjectId(90);
    first.entry_objects = vec![vec![PinnedObjectId(90); 68]];
    let mut second = provider_with_tables(82, "/opt/libsofthsm2.so", 1, 68, true);
    second.object = PinnedObjectId(91);
    second.entry_objects = vec![vec![PinnedObjectId(91); 68]];
    let identities = BTreeMap::from([
        (PinnedObjectId(90), test_identity(82, "sha-twin")),
        (PinnedObjectId(91), test_identity(82, "sha-twin")),
    ]);
    let rebuilt = plan.rebuild_from_sources_with_identities(&[first, second], &[], &identities);
    assert_eq!(
        rebuilt.reclaimed.len(),
        68,
        "one pin rides the retired cells, the other pays fresh"
    );
    let positions: BTreeSet<_> = rebuilt.reclaimed.values().copied().collect();
    assert_eq!(positions.len(), 68, "no retired position is ticketed twice");
    let delta = plan.extend_exact(rebuilt).unwrap();
    let indices: BTreeSet<u32> = delta.new.iter().map(|slot| slot.index).collect();
    assert_eq!(
        indices.len(),
        delta.new.len(),
        "every returning target gets its own index"
    );
    assert_eq!(plan.slots.len(), 136, "68 reclaimed + 68 fresh");
    assert_eq!(plan.slot_by_key.len(), 136, "every key has one slot");
    plan.validate_slot_index().expect("a consistent slot index");
}

/// A ticket issued for a table that spilled is not a claim: it must not
/// consume the retired position or mark its key claimed, so a later group
/// in the same merge can still reoccupy that position. Group A's second
/// heuristic table spills against the reserve and targets object 92; group
/// B is another pin of the same file whose own key is reclaimable to that
/// retired cell.
#[test]
fn slot_reclaim_spilled_ticket_does_not_block_a_later_group() {
    let capacity = MAX_SLOTS as usize;
    let ceiling = capacity - shared_scope_reserve(MAX_SLOTS as usize);
    let old = provider_with_tables(82, "/opt/obj92.so", 1, 1, false);
    let mut plan = scoped_plan(std::slice::from_ref(&old), AdmissionScope::Named);
    plan.object_identities
        .insert(PinnedObjectId(82), test_identity(82, "sha-spill"));
    let rebuilt = plan.rebuild_from_sources(&[], &[], &PinnedObjects::empty());
    plan.extend_exact(rebuilt).unwrap();
    plan.revivable.clone_from(&plan.retired_keys);
    assert_eq!(plan.retired_slots.len(), 1, "the old generation retired");

    // The retired cell counts in the in-use total, so the filler leaves
    // room for one fresh table below the ceiling, not two.
    let filler = provider_with_tables(51, "/opt/filler.so", 1, ceiling - 3, true);
    let mut spanning = provider_with_tables(90, "/opt/a.so", 2, 1, false);
    replace_table_targets(
        &mut spanning,
        1,
        &[("C_Sign", 92, 0), ("C_Sign", 92, 8), ("C_Sign", 92, 16)],
    );
    let later = provider_with_tables(91, "/opt/obj92.so", 1, 1, false);
    let identities = BTreeMap::from([
        (PinnedObjectId(91), test_identity(82, "sha-spill")),
        (PinnedObjectId(92), test_identity(82, "sha-spill")),
    ]);
    let rebuilt =
        plan.rebuild_from_sources_with_identities(&[filler, spanning, later], &[], &identities);
    let phantom = AttachKey {
        object: PinnedObjectId(92),
        file_offset: 0,
    };
    let later_key = AttachKey {
        object: PinnedObjectId(91),
        file_offset: 0,
    };
    assert!(
        !rebuilt.reclaimed.contains_key(&phantom),
        "the spilled table's ticket is not committed: {:?}",
        rebuilt.reclaimed
    );
    assert_eq!(
        rebuilt.reclaimed.get(&later_key),
        Some(&0),
        "the later pin claims the retired position: {:?}",
        rebuilt.reclaimed
    );
    let delta = plan.extend_exact(rebuilt).unwrap();
    assert!(
        delta.new.iter().any(|slot| slot.index == 0),
        "the retired index is reoccupied, not a fresh slot: {:?}",
        delta.new.iter().map(|slot| slot.index).collect::<Vec<_>>()
    );
    assert_eq!(
        plan.slots.len(),
        ceiling - 1,
        "no fresh slot is minted beside the reclaimed cell"
    );
    assert_eq!(
        plan.active_slot_count(),
        ceiling - 1,
        "every admitted endpoint stays active"
    );
    assert!(plan.retired_slots.is_empty(), "nothing stays retired");
}

/// Cross-ID reclaim fails closed without a positive file identity match
/// on both sides: a path and offset match alone never reuses a retired
/// cell, and a missing identity on either side keeps it retired.
#[test]
fn slot_reclaim_requires_positive_file_identity() {
    for (old_identity, new_identity, label) in [
        (
            Some(test_identity(82, "sha-old")),
            Some(test_identity(82, "sha-new")),
            "different digest",
        ),
        (
            Some(test_identity(82, "sha-old")),
            None,
            "missing new identity",
        ),
        (
            None,
            Some(test_identity(82, "sha-old")),
            "missing old identity",
        ),
    ] {
        let gen1 = provider_with_tables(82, "/opt/libsofthsm2.so", 1, 68, true);
        let mut plan = scoped_plan(std::slice::from_ref(&gen1), AdmissionScope::Shared);
        if let Some(identity) = old_identity {
            plan.object_identities.insert(PinnedObjectId(82), identity);
        }
        let rebuilt = plan.rebuild_from_sources(&[], &[], &PinnedObjects::empty());
        plan.extend_exact(rebuilt).unwrap();
        plan.revivable.clone_from(&plan.retired_keys);
        let mut returning = provider_with_tables(82, "/opt/libsofthsm2.so", 1, 68, true);
        returning.object = PinnedObjectId(90);
        returning.entry_objects = vec![vec![PinnedObjectId(90); 68]];
        let identities: BTreeMap<_, _> = new_identity
            .map(|identity| (PinnedObjectId(90), identity))
            .into_iter()
            .collect();
        let rebuilt = plan.rebuild_from_sources_with_identities(
            std::slice::from_ref(&returning),
            &[],
            &identities,
        );
        assert!(
            rebuilt.reclaimed.is_empty(),
            "{label}: no ticket without a positive match"
        );
        let delta = plan.extend_exact(rebuilt).unwrap();
        assert!(
            delta.new.iter().all(|slot| slot.index >= 68),
            "{label}: a fresh index, never the retired one"
        );
        assert_eq!(plan.slots.len(), 136, "{label}: fresh slots beside retired");
        assert!(
            plan.retired_slots.contains(&0),
            "{label}: retired cell kept"
        );
    }
}

/// Reclaim restores a cell whose owner was cleared (a candidate that
/// was never accepted): the returning sole owner claims it again, so
/// its counts are attributable instead of `module_unresolved`.
#[test]
fn slot_reclaim_restores_a_cleared_cell_owner() {
    let gen1 = provider_with_tables(82, "/opt/libsofthsm2.so", 1, 68, true);
    let mut plan = scoped_plan(std::slice::from_ref(&gen1), AdmissionScope::Shared);
    plan.object_identities
        .insert(PinnedObjectId(82), test_identity(82, "sha-owner"));
    plan.aggregate_owners.fill(AggregateOwner::Unowned);
    let rebuilt = plan.rebuild_from_sources(&[], &[], &PinnedObjects::empty());
    plan.extend_exact(rebuilt).unwrap();
    plan.revivable.clone_from(&plan.retired_keys);
    let mut returning = provider_with_tables(82, "/opt/libsofthsm2.so", 1, 68, true);
    returning.object = PinnedObjectId(90);
    returning.entry_objects = vec![vec![PinnedObjectId(90); 68]];
    let identities = BTreeMap::from([(PinnedObjectId(90), test_identity(82, "sha-owner"))]);
    let rebuilt = plan.rebuild_from_sources_with_identities(
        std::slice::from_ref(&returning),
        &[],
        &identities,
    );
    plan.extend_exact(rebuilt).unwrap();
    assert_eq!(
        plan.module_of_slot(0),
        Some(plan.modules[0].id),
        "the reclaimed cell has its returning module as sole owner"
    );
    assert_eq!(plan.module_ambiguous, 0);
    assert!(
        plan.slots
            .iter()
            .all(|slot| plan.module_of_slot(slot.index).is_some()),
        "no reclaimed cell stays unresolved"
    );
}

/// Merge's reclaim accounting uses the same names/descriptor gate as
/// extend: a heuristic generation (unknown, count-only) retired
/// revivable is not reclaimed by a corroborated table of the same file,
/// and a same-shape generation is.
#[test]
fn slot_reclaim_merge_requires_matching_names_and_descriptor() {
    let heuristic = provider_with_tables(82, "/opt/libsofthsm2.so", 1, 68, false);
    let mut plan = scoped_plan(std::slice::from_ref(&heuristic), AdmissionScope::Shared);
    plan.object_identities
        .insert(PinnedObjectId(82), test_identity(82, "sha-names"));
    let rebuilt = plan.rebuild_from_sources(&[], &[], &PinnedObjects::empty());
    plan.extend_exact(rebuilt).unwrap();
    plan.revivable.clone_from(&plan.retired_keys);
    let mut corroborated = provider_with_tables(82, "/opt/libsofthsm2.so", 1, 68, true);
    corroborated.object = PinnedObjectId(90);
    corroborated.entry_objects = vec![vec![PinnedObjectId(90); 68]];
    let identities = BTreeMap::from([(PinnedObjectId(90), test_identity(82, "sha-names"))]);
    let rebuilt = plan.rebuild_from_sources_with_identities(
        std::slice::from_ref(&corroborated),
        &[],
        &identities,
    );
    assert!(
        rebuilt.reclaimed.is_empty(),
        "changed names/descriptor must be charged fresh at merge"
    );
    let delta = plan.extend_exact(rebuilt).unwrap();
    assert!(
        delta.new.iter().all(|slot| slot.index >= 68),
        "different evidence never reoccupies the retired indices"
    );
    // A same-shape generation of the same file does ride free.
    let mut same = provider_with_tables(82, "/opt/libsofthsm2.so", 1, 68, false);
    same.object = PinnedObjectId(91);
    same.entry_objects = vec![vec![PinnedObjectId(91); 68]];
    let identities = BTreeMap::from([(PinnedObjectId(91), test_identity(82, "sha-names"))]);
    let rebuilt =
        plan.rebuild_from_sources_with_identities(std::slice::from_ref(&same), &[], &identities);
    assert_eq!(
        rebuilt.reclaimed.len(),
        68,
        "the same count-only shape reclaims its cells"
    );
    let delta = plan.extend_exact(rebuilt).unwrap();
    assert!(
        delta.new.iter().all(|slot| slot.index < 68 + 68),
        "the count-only generation reoccupies retired indices"
    );
}

/// Semantic cross-ID reclaim keeps one module identity: a same-file
/// new pin reoccupies retired semantic cells under the historical
/// module id (positive identity donation), so no cell turns ambiguous
/// and no PARTIAL is latched. The semantic table is a real one (sole
/// complete, export-agreeing), so merge itself issues the tickets.
#[test]
fn slot_reclaim_semantic_same_file_keeps_module_id() {
    let gen1 = sole_complete_module();
    let mut plan = scoped_plan(std::slice::from_ref(&gen1), AdmissionScope::Shared);
    assert_eq!(plan.slots.len(), 68, "gen1 admits");
    assert!(
        plan.slots
            .iter()
            .all(|slot| slot.semantic_authorized && slot.descriptor_index != 0),
        "the admitted generation is semantic"
    );
    plan.object_identities
        .insert(PinnedObjectId(42), test_identity(42, "sha-semantic-cross"));
    let rebuilt = plan.rebuild_from_sources(&[], &[], &PinnedObjects::empty());
    plan.extend_exact(rebuilt).unwrap();
    plan.revivable.clone_from(&plan.retired_keys);
    let mut returning = sole_complete_module();
    returning.object = PinnedObjectId(90);
    returning.entry_objects = vec![vec![PinnedObjectId(90); 68]];
    let identities =
        BTreeMap::from([(PinnedObjectId(90), test_identity(42, "sha-semantic-cross"))]);
    let rebuilt = plan.rebuild_from_sources_with_identities(
        std::slice::from_ref(&returning),
        &[],
        &identities,
    );
    assert_eq!(
        rebuilt.reclaimed.len(),
        68,
        "merge tickets the real semantic cells itself: {:?}",
        rebuilt.reclaimed
    );
    assert!(
        rebuilt
            .slots
            .iter()
            .all(|slot| slot.semantic_authorized && slot.descriptor_index != 0),
        "the returning semantic table keeps its layout proof"
    );
    let delta = plan.extend_exact(rebuilt).unwrap();
    assert_eq!(
        delta.new.iter().map(|slot| slot.index).collect::<Vec<_>>(),
        (0..68).collect::<Vec<_>>(),
        "retired semantic indices reoccupied"
    );
    assert_eq!(plan.slots.len(), 68, "no fresh semantic slots");
    assert_eq!(plan.module_ambiguous, 0, "one module owns the cells");
    assert!(plan.retired_slots.is_empty(), "nothing stays retired");
}

/// A target two groups both name builds a shared, count-only slot
/// (descriptor 0) however semantic either table's evidence is. Merge's
/// reclaim prediction must use that shape so the charged count matches
/// what building and extension actually produce, including at MAX_SLOTS.
#[test]
fn slot_reclaim_predicts_cross_group_targets_as_count_only() {
    let names: Vec<&'static str> = pkcs11_module::FUNCTION_LIST_FIELDS
        .iter()
        .map(|field| field.name)
        .collect();
    assert_eq!(names.len(), 68);
    // A full budget with 68 retired cells of one same-file generation,
    // then that generation's new pin (A, semantic) plus a forwarding
    // table (B) naming the very same targets.
    let scenario = || {
        let filler = provider_with_tables(51, "/opt/filler.so", 1, MAX_SLOTS as usize - 68, true);
        let mut plan = scoped_plan(
            &[filler.clone(), sole_complete_module()],
            AdmissionScope::Shared,
        );
        assert_eq!(plan.slots.len(), MAX_SLOTS as usize, "the budget is full");
        assert!(
            plan.slots
                .iter()
                .filter(|slot| slot.object == PinnedObjectId(42))
                .all(|slot| slot.semantic_authorized && slot.descriptor_index != 0),
            "the retired generation starts semantic"
        );
        plan.object_identities
            .insert(PinnedObjectId(42), test_identity(42, "sha-shared-target"));
        let rebuilt =
            plan.rebuild_from_sources(std::slice::from_ref(&filler), &[], &PinnedObjects::empty());
        let delta = plan.extend_exact(rebuilt).unwrap();
        assert_eq!(delta.retire.len(), 68, "the generation retires");
        assert_eq!(plan.retired_slots.len(), 68);
        plan.revivable.clone_from(&plan.retired_keys);

        let mut returning = sole_complete_module();
        returning.object = PinnedObjectId(90);
        returning.entry_objects = vec![vec![PinnedObjectId(90); 68]];
        let targets: Vec<(&'static str, u32, u64)> = names
            .iter()
            .enumerate()
            .map(|(index, name)| (*name, 90, 0x1000 + index as u64 * 8))
            .collect();
        let mut forwarding = provider_with_tables(91, "/opt/forward.so", 1, 68, false);
        replace_table_targets(&mut forwarding, 0, &targets);
        let identities =
            BTreeMap::from([(PinnedObjectId(90), test_identity(42, "sha-shared-target"))]);
        let rebuilt = plan.rebuild_from_sources_with_identities(
            &[filler, returning, forwarding],
            &[],
            &identities,
        );
        (plan, rebuilt)
    };

    // The shared target builds count-only, so a semantic retired cell
    // cannot be reused, and the returning group's solo shape is semantic:
    // no admission subset guarantees the shared shape. At MAX_SLOTS the
    // honest outcome is a refusal whose charge matches the build, never an
    // extension that has to allocate an uncharged fresh slot.
    let (mut plan, rebuilt) = scenario();
    assert!(
        rebuilt.reclaimed.is_empty(),
        "a shared slot never reclaims a semantic cell: {:?}",
        rebuilt.reclaimed
    );
    assert_eq!(
        rebuilt.modules_skipped.len(),
        2,
        "both groups are refused at the full budget: {:?}",
        rebuilt.modules_skipped
    );
    assert!(
        plan.extend_exact(rebuilt).is_ok(),
        "merge charge and build agree"
    );
    assert_eq!(plan.slots.len(), MAX_SLOTS as usize, "capacity never grows");
    assert_eq!(
        plan.retired_slots.len(),
        68,
        "the semantic cells stay retired"
    );
    assert_eq!(
        plan.active_slot_count(),
        MAX_SLOTS as usize - 68,
        "only the filler stays active"
    );

    // A shared target whose every claimant builds it count-only on its own
    // does ride free: prediction and build agree whatever subset admits,
    // so two heuristic groups reoccupy the retired count-only cells even
    // at MAX_SLOTS.
    let filler = provider_with_tables(51, "/opt/filler.so", 1, MAX_SLOTS as usize - 68, true);
    let shared_targets: Vec<(&'static str, u32, u64)> = (0..68u64)
        .map(|index| ("C_Sign", 42, 0x1000 + index * 8))
        .collect();
    let mut gen1 = provider_with_tables(42, "/opt/obj90.so", 1, 68, false);
    replace_table_targets(&mut gen1, 0, &shared_targets);
    // Named: the full budget is already taken by a corroborated filler, so
    // the heuristic generations only fit while their reclaim is free.
    let mut plan = scoped_plan(&[filler.clone(), gen1], AdmissionScope::Named);
    assert_eq!(plan.slots.len(), MAX_SLOTS as usize, "the budget is full");
    plan.object_identities.insert(
        PinnedObjectId(42),
        test_identity(42, "sha-shared-count-only"),
    );
    assert!(
        plan.slots
            .iter()
            .filter(|slot| slot.object == PinnedObjectId(42))
            .all(|slot| !slot.semantic_authorized && slot.descriptor_index == 0),
        "the retired heuristic generation is count-only"
    );
    let rebuilt =
        plan.rebuild_from_sources(std::slice::from_ref(&filler), &[], &PinnedObjects::empty());
    let delta = plan.extend_exact(rebuilt).unwrap();
    assert_eq!(delta.retire.len(), 68, "the generation retires");
    plan.revivable.clone_from(&plan.retired_keys);
    let targets: Vec<(&'static str, u32, u64)> = (0..68u64)
        .map(|index| ("C_Sign", 90, 0x1000 + index * 8))
        .collect();
    let mut returning = provider_with_tables(90, "/opt/obj90.so", 1, 68, false);
    replace_table_targets(&mut returning, 0, &targets);
    let mut forwarding = provider_with_tables(91, "/opt/forward.so", 1, 68, false);
    replace_table_targets(&mut forwarding, 0, &targets);
    let identities = BTreeMap::from([(
        PinnedObjectId(90),
        test_identity(42, "sha-shared-count-only"),
    )]);
    let rebuilt = plan.rebuild_from_sources_with_identities(
        &[filler, returning, forwarding],
        &[],
        &identities,
    );
    assert_eq!(
        rebuilt.reclaimed.len(),
        68,
        "shared count-only targets reclaim count-only cells: {:?}",
        rebuilt.reclaimed
    );
    let delta = plan.extend_exact(rebuilt).unwrap();
    assert_eq!(delta.new.len(), 68, "the retired indices are reoccupied");
    assert!(
        delta
            .new
            .iter()
            .all(|slot| slot.index as usize >= MAX_SLOTS as usize - 68),
        "every reclaimed index is a retired one"
    );
    assert_eq!(plan.slots.len(), MAX_SLOTS as usize, "no capacity growth");
    assert_eq!(
        plan.active_slot_count(),
        MAX_SLOTS as usize,
        "every cell is active"
    );
    assert!(plan.retired_slots.is_empty(), "nothing stays retired");
}

/// C1: a same-file pin whose engine-stable ModuleId changed must not
/// silently lower a linked semantic cell to count-only. Migration that
/// would newly merge the owners to ambiguous is refused, so the old
/// cell retires and the returning target takes a fresh index that keeps
/// its descriptor; every plan-side downgrade of a linked cell would
/// otherwise need a kernel link replace.
#[test]
fn slot_migration_new_ambiguity_never_downgrades_without_replace() {
    let gen1 = provider_with_tables(82, "/opt/libsofthsm2.so", 1, 68, true);
    let mut plan = scoped_plan(std::slice::from_ref(&gen1), AdmissionScope::Shared);
    plan.object_identities
        .insert(PinnedObjectId(82), test_identity(82, "sha-semantic"));
    let descriptor = crate::kinds::function_id("C_Sign").unwrap() + 1;
    let semantics = crate::kinds::DESCRIPTORS[descriptor as usize];
    for slot in &mut plan.slots {
        slot.descriptor_index = descriptor;
        slot.semantics = semantics;
        slot.semantic_authorized = true;
    }
    let mut gen2 = provider_with_tables(82, "/opt/libsofthsm2.so", 1, 68, true);
    gen2.object = PinnedObjectId(83);
    gen2.entry_objects = vec![vec![PinnedObjectId(83); 68]];
    let identities = BTreeMap::from([(PinnedObjectId(83), test_identity(82, "sha-semantic"))]);
    let mut rebuilt =
        plan.rebuild_from_sources_with_identities(std::slice::from_ref(&gen2), &[], &identities);
    for slot in &mut rebuilt.slots {
        slot.descriptor_index = descriptor;
        slot.semantics = semantics;
        slot.semantic_authorized = true;
    }
    // Engine path: the new pin resolves to a different stable module id
    // (for example another mount id in its PinnedTimingKey).
    let old_id = plan.modules[0].id;
    let new_id = ModuleId(old_id.0 + 7);
    for module in &mut rebuilt.modules {
        module.id = new_id;
    }
    for slot in &mut rebuilt.slots {
        slot.module_ids = vec![new_id];
    }
    let before: Vec<u32> = plan
        .slots
        .iter()
        .map(|slot| slot.descriptor_index)
        .collect();
    let delta = plan.extend_exact_with_stable_module_ids(rebuilt).unwrap();
    let downgraded = plan
        .slots
        .iter()
        .zip(&before)
        .filter(|(slot, old)| slot.descriptor_index == 0 && **old != 0)
        .count();
    assert_eq!(
        delta.replace.len(),
        downgraded,
        "every plan-side descriptor downgrade of a linked cell needs a replace"
    );
    assert_eq!(
        downgraded, 0,
        "a new stable ModuleId must not lower linked semantic cells"
    );
    assert_eq!(delta.retire.len(), 68, "the old pin's cells retire");
    assert_eq!(delta.new.len(), 68, "the new pin gets fresh cells");
    assert!(
        delta.new.iter().all(|slot| slot.descriptor_index != 0),
        "the fresh cells keep the semantic descriptor: {:?}",
        delta
            .new
            .iter()
            .map(|slot| slot.descriptor_index)
            .collect::<Vec<_>>()
    );
    assert_eq!(plan.module_ambiguous, 0, "the owners never merge to rival");
    assert_eq!(
        plan.slots.len(),
        136,
        "one retired and one fresh generation"
    );
}

/// Two sole owners across retired/fresh generations never fold into one
/// row: provider A's retired calls and provider B's fresh calls for the
/// same backend target stay two rows with their own owners and counts.
#[test]
fn manifest_cross_owner_generations_stay_apart_in_the_fold() {
    fn object_identity(tag: &str) -> ObjectIdentity {
        ObjectIdentity {
            kind: IdentityKind::GnuBuildId,
            value: Some(tag.into()),
            sha256: Some(tag.repeat(32)),
            reusable: true,
            note: None,
        }
    }
    fn forwarding_manifest(provider_path: &str, provider_inode: u64, tag: &str) -> Manifest {
        let names: Vec<&'static str> = pkcs11_module::FUNCTION_LIST_FIELDS
            .iter()
            .map(|field| field.name)
            .collect();
        assert_eq!(names.len(), 68);
        Manifest {
            schema: SCHEMA.to_string(),
            module_path: provider_path.into(),
            objects: vec![
                ObjectRecord {
                    id: 0,
                    path: provider_path.into(),
                    identity: object_identity(tag),
                },
                ObjectRecord {
                    id: 1,
                    path: "/opt/backend.so".into(),
                    identity: object_identity("backend"),
                },
            ],
            provenance_objects: vec![
                ProvenanceObject {
                    path: provider_path.into(),
                    device_major: 8,
                    device_minor: 1,
                    inode: provider_inode,
                    identity: object_identity(tag),
                },
                ProvenanceObject {
                    path: "/opt/backend.so".into(),
                    device_major: 8,
                    device_minor: 1,
                    inode: 69,
                    identity: object_identity("backend"),
                },
            ],
            interface_list: Acquisition::Absent,
            surfaces: vec![SurfaceRecord {
                source: SurfaceSource::LegacyFunctionList,
                acquisition: Acquisition::Ok,
                version: None,
                walk: WalkOutcome::Full,
                functions: names
                    .iter()
                    .enumerate()
                    .map(|(index, name)| FunctionRecord {
                        name: (*name).into(),
                        resolution: Resolution::Resolved {
                            object: 1,
                            file_offset: 0x1000 + index as u64 * 8,
                        },
                    })
                    .collect(),
            }],
            vendor_interfaces: vec![],
            alias_groups: vec![],
            selection_evidence: SelectionEvidence::default(),
            getters: Vec::new(),
        }
    }

    let target = PinnedObjectId(69);
    let identity = test_identity(69, "sha-backend");
    let manifest_a = forwarding_manifest("/opt/provider-a.so", 42, "pa");
    let mut plan = build_from_test_sources(&[], std::slice::from_ref(&manifest_a));
    assert_eq!(
        plan.slots.len(),
        68,
        "provider A publishes the backend target"
    );
    assert!(
        plan.slots.iter().all(|slot| {
            slot.object == target
                && slot.module_ids.len() == 1
                && slot.semantic_authorized
                && slot.descriptor_index != 0
        }),
        "provider A sole-owns semantic target cells: {:?}",
        plan.slots
    );
    let owner_a = plan.slots[0].module_ids[0];
    assert_eq!(
        plan.modules
            .iter()
            .find(|module| module.id == owner_a)
            .map(|module| module.object),
        Some(PinnedObjectId(42))
    );
    plan.object_identities.insert(target, identity.clone());
    let retired = plan.rebuild_from_sources(&[], &[], &PinnedObjects::empty());
    let delta = plan.extend_exact(retired).unwrap();
    assert_eq!(delta.retire.len(), 68, "provider A's generation retires");
    plan.revivable.clone_from(&plan.retired_keys);

    let manifest_b = forwarding_manifest("/opt/provider-b.so", 43, "pb");
    let identities = BTreeMap::from([(target, identity)]);
    let owned = plan.active_keys_by_owner();
    let mut rebuilt = build_from_sources_with(
        &[],
        std::slice::from_ref(&manifest_b),
        &[],
        |key, _| u32::try_from(key.inode).ok().map(PinnedObjectId),
        |_, _| true,
        None,
        Some(&identities),
        ExistingAllocation {
            slots: plan.slots.len(),
            active: &plan.slot_by_key,
            revivable: &plan.revivable,
            retired_keys: &plan.retired_keys,
            retired_slots: &plan.retired_slots,
            prior_slots: &plan.slots,
            prior_identities: &plan.object_identities,
            owned: &owned,
            first_plan: Some(&plan.first_plan_objects),
            first_plan_had_provider: plan.first_plan_had_provider,
        },
        false,
        plan.admission_policy,
        plan.admission_scope,
        false,
    );
    rebuilt
        .object_identities
        .extend(identities.iter().map(|(id, facts)| (*id, facts.clone())));
    assert_eq!(
        rebuilt.reclaimed.len(),
        68,
        "the return is reclaim-eligible"
    );
    let owner_b = ModuleId(owner_a.0 + 7);
    for module in &mut rebuilt.modules {
        module.id = owner_b;
    }
    for slot in &mut rebuilt.slots {
        slot.module_ids = vec![owner_b];
    }
    let delta = plan.extend_exact_with_stable_module_ids(rebuilt).unwrap();
    assert_eq!(delta.new.len(), 68, "the rival owner takes fresh cells");
    assert_eq!(plan.slots.len(), 136, "retired plus fresh generations");
    assert_eq!(plan.module_ambiguous, 0);
    assert_eq!(plan.module_of_slot(0), Some(owner_a));
    assert_eq!(plan.module_of_slot(68), Some(owner_b));

    // The production legacy projection builds both rows, so the fold
    // faces exactly the attribution the plan computed for each cell.
    let retired = crate::metrics::slot_report(
        &plan,
        &plan.slots[0],
        SlotStats {
            entered: 3,
            returned: 3,
            ..SlotStats::ZERO
        },
        BTreeMap::new(),
        0,
    );
    let fresh = crate::metrics::slot_report(
        &plan,
        &plan.slots[68],
        SlotStats {
            entered: 5,
            returned: 5,
            ..SlotStats::ZERO
        },
        BTreeMap::new(),
        0,
    );
    assert_eq!(retired.module, Some(owner_a));
    assert_eq!(fresh.module, Some(owner_b));
    let merged = crate::metrics::merge_slot_reports(vec![retired, fresh]);
    assert_eq!(
        merged.len(),
        2,
        "provider A's 3 calls and provider B's 5 calls folded into one row: {merged:?}"
    );
    assert_eq!(merged[0].module, Some(owner_a));
    assert_eq!(merged[0].calls, 3);
    assert_eq!(merged[1].module, Some(owner_b));
    assert_eq!(merged[1].calls, 5);
}

/// I1: a shared-target ticket may ride free only when the built shape
/// cannot depend on whether the co-claimant is admitted. Here the
/// retired cells are count-only, the returning provider is semantic and
/// the co-claimant is refused at capacity. Charging the shared shape
/// would put 68 uncharged semantic slots in the candidate and make
/// `extend_exact` fail; the honest outcome is a counted whole refusal.
#[test]
fn slot_reclaim_shared_target_coclaimant_refusal_never_breaks_extend() {
    let names: Vec<&'static str> = pkcs11_module::FUNCTION_LIST_FIELDS
        .iter()
        .map(|field| field.name)
        .collect();
    let filler = provider_with_tables(51, "/opt/filler.so", 1, MAX_SLOTS as usize - 68, true);
    let mut plan = scoped_plan(
        &[filler.clone(), sole_complete_module()],
        AdmissionScope::Shared,
    );
    assert_eq!(plan.slots.len(), MAX_SLOTS as usize);
    for slot in &mut plan.slots {
        if slot.object == PinnedObjectId(42) {
            slot.descriptor_index = 0;
            slot.semantics = SlotSemantics::COUNT_ONLY;
            slot.semantic_authorized = false;
        }
    }
    plan.object_identities
        .insert(PinnedObjectId(42), test_identity(42, "sha-shared-target"));
    let rebuilt =
        plan.rebuild_from_sources(std::slice::from_ref(&filler), &[], &PinnedObjects::empty());
    plan.extend_exact(rebuilt).unwrap();
    plan.revivable.clone_from(&plan.retired_keys);
    let mut returning = sole_complete_module();
    returning.object = PinnedObjectId(90);
    returning.entry_objects = vec![vec![PinnedObjectId(90); 68]];
    let targets: Vec<(&'static str, u32, u64)> = names
        .iter()
        .enumerate()
        .map(|(index, name)| (*name, 90, 0x1000 + index as u64 * 8))
        .collect();
    // Co-claimant whose leading table is its own fresh demand: it cannot
    // fit the full budget, so it is refused and never joins the slot.
    let mut forwarding = provider_with_tables(91, "/opt/forward.so", 2, 68, false);
    replace_table_targets(&mut forwarding, 1, &targets);
    let identities = BTreeMap::from([(PinnedObjectId(90), test_identity(42, "sha-shared-target"))]);
    let rebuilt = plan.rebuild_from_sources_with_identities(
        &[filler, returning, forwarding],
        &[],
        &identities,
    );
    let tickets = rebuilt.reclaimed.clone();
    let result = plan.extend_exact(rebuilt);
    assert!(
        result.is_ok(),
        "merge charge and build must agree at capacity: {result:?}"
    );
    assert!(
        tickets.is_empty(),
        "a shared shape whose co-claimant can be refused never rides free: {tickets:?}"
    );
    assert_eq!(plan.slots.len(), MAX_SLOTS as usize, "capacity never grows");
    assert_eq!(
        plan.active_slot_count(),
        MAX_SLOTS as usize - 68,
        "the returning generation is a counted refusal, not a slot"
    );
    assert_eq!(
        plan.retired_slots.len(),
        68,
        "the count-only cells stay retired"
    );
}

/// B1: a selection table that renames a ticketed reclaim key changes the
/// slot shape after merge charged it free, so the table must charge that
/// key fresh and be refused here as the counted gap when the budget is
/// full. The refusal is atomic: the ticket survives and the extension
/// still reoccupies the retired cells instead of failing at capacity.
#[test]
fn selection_table_rename_charges_a_reclaim_ticket_before_extend() {
    let filler = provider_with_tables(51, "/opt/filler.so", 1, MAX_SLOTS as usize - 68, true);
    let mut old = provider_with_tables(42, "/opt/ticketed.so", 1, 68, false);
    let old_targets: Vec<(&'static str, u32, u64)> = (0..68u64)
        .map(|index| ("C_Sign", 42, 0x1000 + index * 8))
        .collect();
    replace_table_targets(&mut old, 0, &old_targets);
    let mut plan = scoped_plan(&[filler.clone(), old], AdmissionScope::Named);
    assert_eq!(plan.slots.len(), MAX_SLOTS as usize, "the budget is full");
    plan.object_identities.insert(
        PinnedObjectId(42),
        test_identity(42, "sha-ticketed-selection"),
    );
    let rebuilt =
        plan.rebuild_from_sources(std::slice::from_ref(&filler), &[], &PinnedObjects::empty());
    plan.extend_exact(rebuilt).unwrap();
    assert_eq!(plan.retired_slots.len(), 68, "the generation retired");
    plan.revivable.clone_from(&plan.retired_keys);
    let mut returning = provider_with_tables(42, "/opt/ticketed.so", 1, 68, false);
    returning.object = PinnedObjectId(90);
    returning.entry_objects = vec![vec![PinnedObjectId(90); 68]];
    let returning_targets: Vec<(&'static str, u32, u64)> = (0..68u64)
        .map(|index| ("C_Sign", 90, 0x1000 + index * 8))
        .collect();
    replace_table_targets(&mut returning, 0, &returning_targets);
    let identities = BTreeMap::from([(
        PinnedObjectId(90),
        test_identity(42, "sha-ticketed-selection"),
    )]);
    let mut rebuilt =
        plan.rebuild_from_sources_with_identities(&[filler, returning], &[], &identities);
    let key = AttachKey {
        object: PinnedObjectId(90),
        file_offset: 0x1000,
    };
    assert_eq!(rebuilt.reclaimed.len(), 68, "the returning pin reclaims");
    assert_eq!(
        rebuilt.reclaimed.get(&key),
        Some(&(MAX_SLOTS as usize - 68))
    );
    let module = rebuilt
        .modules
        .iter()
        .find(|module| module.object == PinnedObjectId(90))
        .map(|module| module.id)
        .expect("the returning provider is admitted");
    let error = rebuilt
        .add_selection_table(
            &plan,
            module,
            [selection_target(
                PinnedObjectId(90),
                0x1000,
                "C_VerifyUpdate",
            )],
        )
        .expect_err("the renamed key is charged fresh and cannot fit the full budget");
    assert!(
        error.contains("2113 allocated slots") && error.contains("2112"),
        "the refusal charges the rename: {error}"
    );
    assert_eq!(
        rebuilt.reclaimed.get(&key),
        Some(&(MAX_SLOTS as usize - 68)),
        "a refused table leaves the reclaim ticket in place"
    );
    let delta = plan
        .extend_exact_with_stable_module_ids(rebuilt)
        .unwrap_or_else(|error| {
            panic!("a counted selection refusal must not break extend: {error}")
        });
    assert_eq!(delta.retire.len(), 0);
    assert_eq!(delta.new.len(), 68, "the retired indices are reoccupied");
    assert!(
        delta
            .new
            .iter()
            .all(|slot| slot.index as usize >= MAX_SLOTS as usize - 68),
        "every returning target reuses a retired index"
    );
    assert_eq!(plan.slots.len(), MAX_SLOTS as usize, "capacity never grows");
    assert_eq!(plan.active_slot_count(), MAX_SLOTS as usize);
    assert!(plan.retired_slots.is_empty(), "nothing stays retired");
}

/// I2: a reclaim that would newly make a semantic cell ambiguous prefers
/// a fresh index that keeps the descriptor while the budget allows it.
/// The retired cells stay retired; nothing is lowered silently.
#[test]
fn slot_reclaim_new_ambiguity_prefers_a_fresh_semantic_index() {
    let mut plan = scoped_plan(
        std::slice::from_ref(&sole_complete_module()),
        AdmissionScope::Shared,
    );
    assert_eq!(plan.slots.len(), 68);
    plan.object_identities
        .insert(PinnedObjectId(42), test_identity(42, "sha-new-ambiguous"));
    let rebuilt = plan.rebuild_from_sources(&[], &[], &PinnedObjects::empty());
    plan.extend_exact(rebuilt).unwrap();
    plan.revivable.clone_from(&plan.retired_keys);
    let mut returning = sole_complete_module();
    returning.object = PinnedObjectId(90);
    returning.entry_objects = vec![vec![PinnedObjectId(90); 68]];
    let identities = BTreeMap::from([(PinnedObjectId(90), test_identity(42, "sha-new-ambiguous"))]);
    let mut rebuilt = plan.rebuild_from_sources_with_identities(
        std::slice::from_ref(&returning),
        &[],
        &identities,
    );
    assert_eq!(
        rebuilt.reclaimed.len(),
        68,
        "merge tickets the retired semantic cells"
    );
    // A different stable module id makes the returning owner a rival.
    let new_id = ModuleId(1);
    for module in &mut rebuilt.modules {
        module.id = new_id;
    }
    for slot in &mut rebuilt.slots {
        slot.module_ids = vec![new_id];
    }
    let delta = plan.extend_exact_with_stable_module_ids(rebuilt).unwrap();
    assert_eq!(delta.retire.len(), 0, "the retired cells are not reused");
    assert_eq!(delta.replace.len(), 0, "no linked cell is lowered");
    assert_eq!(delta.new.len(), 68);
    assert!(
        delta.new.iter().all(|slot| slot.descriptor_index != 0),
        "the fresh cells keep their semantic descriptors: {:?}",
        delta
            .new
            .iter()
            .map(|slot| slot.descriptor_index)
            .collect::<Vec<_>>()
    );
    assert_eq!(plan.module_ambiguous, 0, "fresh cells keep one owner");
    assert_eq!(plan.slots.len(), 136, "the retired generation stays");
    assert_eq!(
        plan.retired_slots.len(),
        68,
        "the old semantic cells are untouched"
    );
}

/// I2 fallback: once the fresh charge would be refused, the reclaim is
/// applied as count-only and still counts. The cell is never silently
/// lowered while a fresh semantic index was affordable.
#[test]
fn slot_reclaim_new_ambiguity_lowers_to_count_only_at_capacity() {
    let filler = provider_with_tables(51, "/opt/filler.so", 1, MAX_SLOTS as usize - 68, true);
    let mut plan = scoped_plan(
        &[filler.clone(), sole_complete_module()],
        AdmissionScope::Shared,
    );
    assert_eq!(plan.slots.len(), MAX_SLOTS as usize);
    plan.object_identities.insert(
        PinnedObjectId(42),
        test_identity(42, "sha-new-ambiguous-full"),
    );
    let rebuilt =
        plan.rebuild_from_sources(std::slice::from_ref(&filler), &[], &PinnedObjects::empty());
    plan.extend_exact(rebuilt).unwrap();
    plan.revivable.clone_from(&plan.retired_keys);
    let mut returning = sole_complete_module();
    returning.object = PinnedObjectId(90);
    returning.entry_objects = vec![vec![PinnedObjectId(90); 68]];
    let identities = BTreeMap::from([(
        PinnedObjectId(90),
        test_identity(42, "sha-new-ambiguous-full"),
    )]);
    let mut rebuilt =
        plan.rebuild_from_sources_with_identities(&[filler, returning], &[], &identities);
    assert_eq!(rebuilt.reclaimed.len(), 68);
    // Module 0 is the filler; the returning module gets a rival id.
    let returning_id = ModuleId(2);
    let returning_object = PinnedObjectId(90);
    for module in &mut rebuilt.modules {
        if module.object == returning_object {
            module.id = returning_id;
        }
    }
    for slot in &mut rebuilt.slots {
        if slot.object == returning_object {
            slot.module_ids = vec![returning_id];
        }
    }
    let delta = plan.extend_exact_with_stable_module_ids(rebuilt).unwrap();
    assert_eq!(delta.retire.len(), 0);
    assert_eq!(delta.new.len(), 68);
    assert!(
        delta.new.iter().all(|slot| slot.descriptor_index == 0),
        "the capacity fallback is count-only: {:?}",
        delta
            .new
            .iter()
            .map(|slot| slot.descriptor_index)
            .collect::<Vec<_>>()
    );
    assert_eq!(delta.new[0].index, (MAX_SLOTS as usize - 68) as u32);
    assert_eq!(
        plan.module_ambiguous, 68,
        "the counted cells report the rival owner"
    );
    assert_eq!(plan.slots.len(), MAX_SLOTS as usize, "no capacity growth");
    assert_eq!(plan.active_slot_count(), MAX_SLOTS as usize);
    for slot in &delta.new {
        assert!(
            !slot.semantic_authorized,
            "a lowered reclaim clears semantic authority: {slot:?}"
        );
        assert!(
            !plan.is_standard_layout_slot(slot.index),
            "a lowered reclaim keeps no standard-layout basis: {slot:?}"
        );
        assert!(
            !plan.slots[slot.index as usize].semantic_authorized,
            "the committed cell clears semantic authority: {slot:?}"
        );
    }
}

/// A count-only copy of a semantic provider: the same exact targets
/// (object, path, offsets) with no semantic authority. `unknown` clears
/// the export witness too, so every presented name is `unknown`; without
/// it the names stay authorized but the unfinished scan keeps the table
/// count-only.
fn count_only_copy(module: &ReconciledModule, unknown: bool) -> ReconciledModule {
    let mut copy = module.clone();
    copy.scanned.tables_scan_finished = false;
    for table in &mut copy.scanned.tables {
        table.live_return = false;
        table.manifest_supported = false;
    }
    if unknown {
        copy.exports = Default::default();
        copy.getter_present = false;
    }
    copy
}

#[test]
fn same_key_count_only_reclaim_requires_unknown_or_a_known_subset() {
    let mut slot = Slot {
        index: 3,
        descriptor_index: 1,
        object: PinnedObjectId(42),
        object_path: "/opt/p.so".into(),
        file_offset: 0x1000,
        names: vec!["C_Sign".into(), "C_Verify".into()],
        aliased: true,
        semantics: crate::kinds::DESCRIPTORS[1],
        semantic_authorized: true,
        semantic_ambiguous: false,
        fork_safe: false,
        module_ids: vec![ModuleId(0)],
    };
    slot.semantics = crate::kinds::DESCRIPTORS[slot.descriptor_index as usize];
    let key = AttachKey::of(&slot);
    let facts = RetiredSlotFacts {
        position: 3,
        key,
        slot: &slot,
        identity: None,
    };
    let reclaim = |names: &[&str], descriptor: u32, semantic: bool, key: AttachKey| {
        let names: Vec<String> = names.iter().map(|name| (*name).to_string()).collect();
        let target = ReclaimTarget {
            key,
            path: "/opt/p.so",
            names: &names,
            descriptor_index: descriptor,
            semantic_authorized: semantic,
            identity: None,
        };
        reclaimable(&facts, &target)
    };
    assert!(
        reclaim(&[UNKNOWN_FUNCTION_NAME], 0, false, key),
        "an unlearned count-only return reoccupies its own index"
    );
    assert!(
        reclaim(&["C_Sign"], 0, false, key),
        "a known-name subset reoccupies its own index"
    );
    assert!(
        reclaim(&["C_Sign", "C_Verify"], 0, false, key),
        "the same names as a count-only return reoccupy it"
    );
    assert!(
        !reclaim(&["C_Sign", "C_Verify", "C_InitPIN"], 0, false, key),
        "a name the retired cell never carried fails closed"
    );
    assert!(
        !reclaim(&["C_Finalize"], 0, false, key),
        "a different name fails closed"
    );
    assert!(
        !reclaim(&["C_Sign"], 2, false, key),
        "only a count-only return takes the relaxed shape"
    );
    assert!(
        !reclaim(&["C_Sign"], 0, true, key),
        "an authorized return is not a count-only return"
    );
    let other_key = AttachKey {
        object: PinnedObjectId(43),
        file_offset: 0x1000,
    };
    assert!(
        !reclaim(&[UNKNOWN_FUNCTION_NAME], 0, false, other_key),
        "the relaxed shape is same-key only"
    );
}

/// O2: a same-key count-only return reoccupies its own retired index,
/// keeps the old authorized names (as the kept path does for `unknown`)
/// and attaches count-only on a new link. Before the fix, a retired
/// semantic generation whose names the kept path had restored rejected
/// the returning `unknown` shape and burned 68 fresh slots.
#[test]
fn slot_reclaim_same_key_count_only_return_reoccupies_its_retired_index() {
    for (label, unknown) in [("unknown names", true), ("authorized names", false)] {
        let semantic = sole_complete_module();
        let mut plan = scoped_plan(std::slice::from_ref(&semantic), AdmissionScope::Shared);
        assert_eq!(plan.slots.len(), 68, "{label}");
        assert_eq!(plan.active_slot_count(), 68, "{label}");
        assert!(
            plan.slots
                .iter()
                .any(|slot| slot.semantic_authorized && slot.descriptor_index != 0),
            "{label}: the generation carries semantic authority"
        );
        assert_eq!(plan.standard_layout_slots.len(), 68, "{label}");
        let old_names: Vec<Vec<String>> =
            plan.slots.iter().map(|slot| slot.names.clone()).collect();
        let rebuilt = plan.rebuild_from_sources(&[], &[], &PinnedObjects::empty());
        plan.extend_exact(rebuilt).unwrap();
        assert_eq!(plan.retired_slots.len(), 68, "{label}");
        plan.revivable.clone_from(&plan.retired_keys);

        let returning = count_only_copy(&semantic, unknown);
        let rebuilt = plan.rebuild_from_sources(
            std::slice::from_ref(&returning),
            &[],
            &PinnedObjects::empty(),
        );
        assert_eq!(rebuilt.slots.len(), 68, "{label}");
        assert!(
            rebuilt
                .slots
                .iter()
                .all(|slot| slot.descriptor_index == 0 && !slot.semantic_authorized),
            "{label}: the rebuilt generation is count-only"
        );
        assert_eq!(
            rebuilt.reclaimed.len(),
            68,
            "{label}: merge tickets the same-key count-only return"
        );
        let delta = plan.extend_exact(rebuilt).unwrap_or_else(|error| {
            panic!("{label}: a same-key count-only reclaim must not refuse: {error}")
        });
        assert!(delta.retire.is_empty(), "{label}");
        assert_eq!(delta.new.len(), 68, "{label}: new links, not replacements");
        assert!(
            delta
                .new
                .iter()
                .all(|slot| slot.descriptor_index == 0 && !slot.semantic_authorized),
            "{label}: the reoccupied cells attach count-only"
        );
        assert_eq!(plan.slots.len(), 68, "{label}: no fresh slot was burned");
        assert_eq!(plan.active_slot_count(), 68, "{label}");
        assert!(plan.retired_slots.is_empty(), "{label}");
        for (index, names) in old_names.iter().enumerate() {
            let slot = &plan.slots[index];
            assert_eq!(slot.descriptor_index, 0, "{label}: descriptor 0");
            assert!(!slot.semantic_authorized, "{label}");
            assert!(
                !plan.standard_layout_slots.contains(&(index as u32)),
                "{label}: the count-only cell keeps no standard-layout basis"
            );
            assert_eq!(slot.names, *names, "{label}: the old authorized names stay");
            assert_eq!(
                plan.effective_semantics(slot),
                SlotSemantics::COUNT_ONLY,
                "{label}"
            );
            assert!(!plan.slot_is_module_ambiguous(index as u32), "{label}");
        }
        assert_eq!(
            delta
                .new
                .iter()
                .map(|slot| slot.index)
                .collect::<BTreeSet<_>>(),
            (0..68u32).collect(),
            "{label}: every retired index is reoccupied"
        );
        plan.validate_slot_index().expect("topology stays clean");
    }
}

/// O2 twin: the semantic -> count-only -> retired -> count-only flip
/// cycle reuses one generation instead of burning 68 fresh slots per
/// cycle. Thirty-two cycles stay at 68 slots, no refusal and no abort.
#[test]
fn slot_reclaim_count_only_flip_cycles_reuse_their_generation() {
    let semantic = sole_complete_module();
    let count_only = count_only_copy(&semantic, true);
    let mut plan = scoped_plan(std::slice::from_ref(&semantic), AdmissionScope::Shared);
    assert_eq!(plan.slots.len(), 68);
    let authorized: Vec<Vec<String>> = plan.slots.iter().map(|slot| slot.names.clone()).collect();
    for cycle in 0..32 {
        let rebuilt = plan.rebuild_from_sources(
            std::slice::from_ref(&semantic),
            &[],
            &PinnedObjects::empty(),
        );
        plan.extend_exact(rebuilt)
            .unwrap_or_else(|error| panic!("cycle {cycle} semantic rebuild: {error}"));
        let rebuilt = plan.rebuild_from_sources(
            std::slice::from_ref(&count_only),
            &[],
            &PinnedObjects::empty(),
        );
        plan.extend_exact(rebuilt)
            .unwrap_or_else(|error| panic!("cycle {cycle} count-only rebuild: {error}"));
        assert_eq!(
            plan.slots.len(),
            68,
            "cycle {cycle}: the flip burns no cell"
        );
        assert_eq!(plan.active_slot_count(), 68, "cycle {cycle}");
        assert!(
            plan.slots.iter().all(|slot| slot.descriptor_index == 0),
            "cycle {cycle}: every cell is count-only"
        );

        let rebuilt = plan.rebuild_from_sources(&[], &[], &PinnedObjects::empty());
        plan.extend_exact(rebuilt)
            .unwrap_or_else(|error| panic!("cycle {cycle} retire all: {error}"));
        assert_eq!(plan.retired_slots.len(), 68, "cycle {cycle}");
        plan.revivable.clone_from(&plan.retired_keys);

        let rebuilt = plan.rebuild_from_sources(
            std::slice::from_ref(&count_only),
            &[],
            &PinnedObjects::empty(),
        );
        assert_eq!(
            rebuilt.reclaimed.len(),
            68,
            "cycle {cycle}: merge tickets its own retired generation"
        );
        assert!(
            rebuilt.modules_skipped.is_empty(),
            "cycle {cycle}: no counted refusal: {:?}",
            rebuilt.modules_skipped
        );
        plan.extend_exact(rebuilt).unwrap_or_else(|error| {
            panic!("cycle {cycle}: the flipped generation must not abort: {error}")
        });
        assert_eq!(
            plan.slots.len(),
            68,
            "cycle {cycle}: the count-only return reoccupies its own cells"
        );
        assert_eq!(plan.active_slot_count(), 68, "cycle {cycle}");
        assert!(plan.retired_slots.is_empty(), "cycle {cycle}");
        assert!(plan.standard_layout_slots.is_empty(), "cycle {cycle}");
        assert!(
            plan.slots.iter().all(|slot| !slot.semantic_authorized),
            "cycle {cycle}: a count-only reclaim clears semantic authority"
        );
    }
    for (index, names) in authorized.iter().enumerate() {
        assert_eq!(plan.slots[index].names, *names);
        assert_eq!(plan.slots[index].descriptor_index, 0);
        assert!(!plan.slots[index].semantic_authorized);
    }
}

/// Growth omission at true capacity: an extension that would exceed the
/// lifetime budget drops whole overflowing NEW module objects, records
/// them as counted named refusals, and keeps every retire/replace/active
/// cell. Nothing here may reach the engine's fatal capacity branch.
#[test]
fn extend_at_capacity_drops_whole_overflowing_new_modules() {
    let filler = provider_with_tables(51, "/opt/filler.so", 1, MAX_SLOTS as usize - 100, true);
    let mut plan = scoped_plan(std::slice::from_ref(&filler), AdmissionScope::Shared);
    assert_eq!(plan.slots.len(), MAX_SLOTS as usize - 100);
    let active_keys: BTreeSet<AttachKey> = plan.slot_by_key.keys().copied().collect();
    let new = provider_with_tables(52, "/opt/new.so", 1, 101, true);
    // The kept subset stays well under the ceiling on both capacities
    // (wide 512, FULL 300): the rebuilt snapshot is valid on its own
    // (613 <= 2,112 wide, 401 <= 512 FULL) and only the prior
    // lifetime allocation makes the extension overflow.
    let kept_endpoints = if cfg!(feature = "wide-detailed-2112") {
        512
    } else {
        300
    };
    let kept = provider_with_tables(51, "/opt/filler.so", 1, kept_endpoints, true);
    let rebuilt = scoped_plan(&[kept, new.clone()], AdmissionScope::Shared);
    assert_eq!(rebuilt.slots.len(), kept_endpoints + 101);
    let added: BTreeSet<AttachKey> = rebuilt
        .slot_by_key
        .keys()
        .filter(|key| !active_keys.contains(key))
        .copied()
        .collect();
    assert_eq!(added.len(), 101);
    let delta = plan
        .extend_exact_with_stable_module_ids(rebuilt)
        .unwrap_or_else(|error| {
            panic!("an at-capacity new module must be a counted refusal, not an abort: {error}")
        });
    assert_eq!(
        delta.retire.len(),
        MAX_SLOTS as usize - 100 - kept_endpoints
    );
    assert!(
        delta.new.is_empty(),
        "the overflowing new object is dropped whole"
    );
    assert_eq!(
        plan.slots.len(),
        MAX_SLOTS as usize - 100,
        "capacity is unchanged"
    );
    assert_eq!(
        plan.active_slot_count(),
        kept_endpoints,
        "the kept cells stay active"
    );
    assert_eq!(
        plan.retired_slots.len(),
        MAX_SLOTS as usize - 100 - kept_endpoints,
        "the retired cells stay retired"
    );
    assert!(
        plan.slots
            .iter()
            .all(|slot| slot.object != PinnedObjectId(52)),
        "the new object owns no cell"
    );
    assert!(
        plan.modules
            .iter()
            .all(|module| module.object != PinnedObjectId(52))
    );
    let refusals: Vec<_> = plan.refused_modules_typed().collect();
    assert_eq!(refusals.len(), 1, "{refusals:?}");
    let (object, skipped, kind) = refusals[0];
    assert_eq!(object, PinnedObjectId(52));
    assert_eq!(skipped.subject, "/opt/new.so");
    assert_eq!(kind, RefusalKind::CapacityWhole);
    assert_eq!(
        whole_refusal_needed_count(&skipped.reason),
        Some(101),
        "the refusal counts the omitted endpoints: {}",
        skipped.reason
    );
    assert_eq!(plan.modules_skipped.len(), 1);
    assert_eq!(plan.modules_skipped[0].subject, "/opt/new.so");
    plan.validate_slot_index()
        .expect("the partial topology stays clean");
}

/// Growth-omission twin: an object that reuses cells in place is
/// continuing growth, not a whole refusal. The prior plan sits at
/// MAX_SLOTS (2,044 filler cells + 68 gen1 cells, pin 82,
/// `sha-migrate`); gen2 is the same file at pin 83 with the same 68
/// offsets plus 40 fresh targets, so the extension overflows by exactly
/// the fresh 40. The fallback gives those 40 back as a counted growth
/// gap and keeps gen2's module on the 68 in-place migrations: they
/// stay active, owned and attributed, never ownerless.
#[test]
fn extend_at_capacity_keeps_in_place_migrations_of_an_omitted_module() {
    let filler = provider_with_tables(51, "/opt/filler.so", 1, MAX_SLOTS as usize - 68, true);
    let gen1 = provider_with_tables(82, "/opt/libsofthsm2.so", 1, 68, true);
    let mut plan = scoped_plan(&[filler, gen1], AdmissionScope::Shared);
    assert_eq!(plan.slots.len(), MAX_SLOTS as usize);
    assert_eq!(plan.active_slot_count(), MAX_SLOTS as usize);
    plan.object_identities
        .insert(PinnedObjectId(82), test_identity(82, "sha-migrate"));
    let gen1_offsets: BTreeSet<u64> = (0..68).map(|entry| entry * 8).collect();
    let gen1_positions: Vec<usize> = plan
        .slots
        .iter()
        .enumerate()
        .filter(|(_, slot)| {
            slot.object == PinnedObjectId(82) && gen1_offsets.contains(&slot.file_offset)
        })
        .map(|(position, _)| position)
        .collect();
    assert_eq!(gen1_positions.len(), 68);
    let mut gen2 = provider_with_tables(82, "/opt/libsofthsm2.so", 1, 108, true);
    gen2.object = PinnedObjectId(83);
    gen2.entry_objects = vec![vec![PinnedObjectId(83); 108]];
    // The rebuilt snapshot fits on its own (108 <= 2,112): only the
    // capture-lifetime prior allocation makes the extension overflow.
    let mut rebuilt = scoped_plan(std::slice::from_ref(&gen2), AdmissionScope::Shared);
    assert_eq!(rebuilt.slots.len(), 108);
    rebuilt
        .object_identities
        .insert(PinnedObjectId(83), test_identity(82, "sha-migrate"));
    let delta = plan.extend_exact(rebuilt).unwrap_or_else(|error| {
        panic!("the at-capacity drop must not abort the extension: {error}")
    });
    assert_eq!(
        delta.retire.len(),
        MAX_SLOTS as usize - 68,
        "only the filler retires; the 68 in-place gen1 cells do not"
    );
    assert!(
        delta.retire.iter().all(|slot| {
            slot.object_path != "/opt/libsofthsm2.so" || !gen1_offsets.contains(&slot.file_offset)
        }),
        "a migrated gen1 cell retired with the dropped object: {:?}",
        delta
            .retire
            .iter()
            .filter(|slot| slot.object_path == "/opt/libsofthsm2.so")
            .map(|slot| (slot.index, slot.file_offset))
            .collect::<Vec<_>>()
    );
    for position in &gen1_positions {
        assert!(
            plan.is_active(*position as u32),
            "gen1 position {position} must stay active through the omission"
        );
        assert_eq!(plan.slots[*position].object, PinnedObjectId(83));
        assert!(gen1_offsets.contains(&plan.slots[*position].file_offset));
    }
    let refusals: Vec<_> = plan.refused_modules_typed().collect();
    assert_eq!(refusals.len(), 1, "{refusals:?}");
    let (object, skipped, kind) = refusals[0];
    assert_eq!(object, PinnedObjectId(83));
    assert_eq!(skipped.subject, "/opt/libsofthsm2.so");
    assert_eq!(kind, RefusalKind::GrowthOmission);
    assert_eq!(
        growth_omitted_count(&skipped.reason),
        Some(40),
        "the gap counts the fresh cells only, never the in-place reuses: {}",
        skipped.reason
    );
    assert!(
        skipped.reason.contains("kept its 68 attached"),
        "the gap names the kept cells: {}",
        skipped.reason
    );
    let module = plan
        .modules
        .iter()
        .find(|module| module.object == PinnedObjectId(83))
        .expect("the continuing module stays admitted")
        .id;
    for position in gen1_positions {
        assert_eq!(
            plan.slots[position].module_ids,
            [module],
            "no ownerless active cell at {position}"
        );
        assert_eq!(
            plan.module_of_slot(position as u32),
            Some(module),
            "the migrated cell keeps its attribution at {position}"
        );
    }
    plan.validate_slot_index()
        .expect("the partial topology stays clean");
}

/// Exact-shape count-only reclaim keeps its `[unknown]` name: when the
/// retired cell carried no naming witness either, restoring its names
/// over the returning `unknown` must not strip the last name and leave
/// the display label empty.
#[test]
fn slot_reclaim_unknown_only_restore_keeps_the_unnamed_label() {
    let count_only = count_only_copy(&sole_complete_module(), true);
    let mut plan = scoped_plan(std::slice::from_ref(&count_only), AdmissionScope::Shared);
    assert_eq!(plan.slots.len(), 68);
    assert!(
        plan.slots
            .iter()
            .all(|slot| slot.names == [UNKNOWN_FUNCTION_NAME]),
        "the count-only generation carries no name witness"
    );
    let rebuilt = plan.rebuild_from_sources(&[], &[], &PinnedObjects::empty());
    plan.extend_exact(rebuilt).unwrap();
    assert_eq!(plan.retired_slots.len(), 68);
    plan.revivable.clone_from(&plan.retired_keys);
    let rebuilt = plan.rebuild_from_sources(
        std::slice::from_ref(&count_only),
        &[],
        &PinnedObjects::empty(),
    );
    assert_eq!(rebuilt.reclaimed.len(), 68);
    let delta = plan.extend_exact(rebuilt).unwrap();
    assert_eq!(delta.new.len(), 68);
    for slot in &plan.slots {
        assert_eq!(
            slot.names,
            [UNKNOWN_FUNCTION_NAME],
            "the reclaim keeps the transparent unknown rather than emptying names"
        );
        assert_eq!(slot.descriptor_index, 0);
        assert!(!slot.semantic_authorized);
        let label = plan.label_of(slot);
        assert!(
            label.ends_with("(unnamed)"),
            "slot {} must read as an unnamed function, not an empty name: {label:?}",
            slot.index
        );
    }
}

/// Cross-pin count-only reclaim onto a retired unknown row merges
/// the retired row's reasons into the returning key: the retired
/// row proved the target unproven one way, the return proves it
/// another, and the reclaimed slot must read both — never the
/// returning claim alone, and nothing stays under the retired key.
#[test]
fn slot_reclaim_cross_pin_unknown_return_merges_retired_reasons() {
    let identity = test_identity(7, "sha-xpin-unknown-reasons");
    let worker = |pin: u32| {
        let mut module = sole_complete_module();
        module.object = PinnedObjectId(pin);
        module.scanned.key = scanned_key(PinnedObjectId(pin));
        for entry in &mut module.scanned.tables[0].entries {
            entry.object = scanned_key(PinnedObjectId(pin));
        }
        module.entry_objects = vec![vec![PinnedObjectId(pin); 68]];
        module.forward_verified = vec![vec![false; 68]];
        count_only_copy(&module, true)
    };
    let mut plan = scoped_plan(&[], AdmissionScope::Named);
    // Pin 100 arrives unknown count-only and retires.
    let identities = BTreeMap::from([(PinnedObjectId(100), identity.clone())]);
    let rebuilt = plan.rebuild_from_sources_with_identities(
        std::slice::from_ref(&worker(100)),
        &[],
        &identities,
    );
    plan.extend_exact(rebuilt)
        .unwrap_or_else(|error| panic!("pin 100 arrival must not refuse: {error}"));
    assert_eq!(plan.slots.len(), 68);
    assert!(
        plan.slots
            .iter()
            .all(|slot| slot.names == [UNKNOWN_FUNCTION_NAME]),
        "pin 100 attaches unknown"
    );
    let natural: Vec<&str> = plan.unnamed_reasons_of(&plan.slots[0]);
    assert!(
        !natural.is_empty(),
        "precondition: the unknown row carries a reason"
    );
    let retired = plan.rebuild_from_sources(&[], &[], &PinnedObjects::empty());
    plan.extend_exact(retired)
        .unwrap_or_else(|error| panic!("pin 100 exit must not refuse: {error}"));
    assert_eq!(plan.retired_slots.len(), 68, "pin 100 retires");
    // A second witness proved the same targets unproven another
    // way before they retired (extend surgery legitimately unions
    // both tokens onto one key; see
    // mixed_unproven_sources_union_their_reasons).
    let extra = if natural.contains(&UnprovenNames::HeuristicTable.token()) {
        UnprovenNames::SelectionWithoutStandardProof
    } else {
        UnprovenNames::HeuristicTable
    };
    let retired_keys: Vec<AttachKey> = plan.slots.iter().map(AttachKey::of).collect();
    for key in &retired_keys {
        plan.slot_unnamed_reasons
            .get_mut(key)
            .expect("the retired unknown row keeps its reason entry")
            .insert(extra);
    }
    plan.revivable.clone_from(&plan.retired_keys);
    // The same file returns on a new pin: 68 tickets, and the
    // return reoccupies the retired unknown cells in place.
    let returning = worker(101);
    let identities = BTreeMap::from([(PinnedObjectId(101), identity.clone())]);
    let rebuilt = plan.rebuild_from_sources_with_identities(
        std::slice::from_ref(&returning),
        &[],
        &identities,
    );
    assert_eq!(
        rebuilt.reclaimed.len(),
        68,
        "merge tickets the cross-pin unknown return"
    );
    let delta = plan
        .extend_exact(rebuilt)
        .unwrap_or_else(|error| panic!("the unknown return must not refuse: {error}"));
    assert_eq!(delta.new.len(), 68);
    assert!(
        delta.new.iter().all(|slot| (slot.index as usize) < 68),
        "the return reoccupies, never fresh"
    );
    assert_eq!(plan.slots.len(), 68, "no fresh cell burns");
    assert!(plan.retired_slots.is_empty());
    let retired_sample = AttachKey {
        object: PinnedObjectId(100),
        file_offset: 0x1000,
    };
    assert!(
        !plan.slot_unnamed_reasons.contains_key(&retired_sample),
        "nothing stays under the retired key"
    );
    for slot in &plan.slots {
        assert_eq!(
            slot.names,
            [UNKNOWN_FUNCTION_NAME],
            "cell {} stays unknown",
            slot.index
        );
        let reasons = plan.unnamed_reasons_of(slot);
        assert!(
            reasons.contains(&extra.token()),
            "cell {} keeps the retired row's reason: {reasons:?}",
            slot.index
        );
        for token in &natural {
            assert!(
                reasons.contains(token),
                "cell {} keeps the returning claim's reason: {reasons:?}",
                slot.index
            );
        }
    }
    plan.validate_slot_index()
        .expect("the partial topology stays clean");
}

/// Same-file pin migration carries the superseded key's reasons
/// to the new key: the migrated slot reads the union of what the
/// old pin's row and the returning row proved, not the return
/// alone, and nothing stays under the superseded pin.
#[test]
fn pin_migration_carries_unnamed_reasons_to_the_new_key() {
    let identity = test_identity(82, "sha-migrate-reasons");
    let worker = |pin: u32| {
        let mut module = sole_complete_module();
        module.object = PinnedObjectId(pin);
        module.scanned.key = scanned_key(PinnedObjectId(pin));
        for entry in &mut module.scanned.tables[0].entries {
            entry.object = scanned_key(PinnedObjectId(pin));
        }
        module.entry_objects = vec![vec![PinnedObjectId(pin); 68]];
        module.forward_verified = vec![vec![false; 68]];
        count_only_copy(&module, true)
    };
    let mut plan = scoped_plan(std::slice::from_ref(&worker(82)), AdmissionScope::Shared);
    assert_eq!(plan.slots.len(), 68);
    assert!(
        plan.slots
            .iter()
            .all(|slot| slot.names == [UNKNOWN_FUNCTION_NAME]),
        "pin 82 attaches unknown"
    );
    let natural: Vec<&str> = plan.unnamed_reasons_of(&plan.slots[0]);
    assert!(
        !natural.is_empty(),
        "precondition: the unknown row carries a reason"
    );
    plan.object_identities
        .insert(PinnedObjectId(82), identity.clone());
    // A second witness proved the same targets unproven another
    // way (extend surgery legitimately unions both tokens onto
    // one key; see mixed_unproven_sources_union_their_reasons).
    let extra = if natural.contains(&UnprovenNames::HeuristicTable.token()) {
        UnprovenNames::SelectionWithoutStandardProof
    } else {
        UnprovenNames::HeuristicTable
    };
    let old_keys: Vec<AttachKey> = plan.slots.iter().map(AttachKey::of).collect();
    for key in &old_keys {
        plan.slot_unnamed_reasons
            .get_mut(key)
            .expect("the unknown row keeps its reason entry")
            .insert(extra);
    }
    // The same file reappears on a new pin with the same offsets:
    // the still-active cells migrate in place, with no retire/new
    // delta.
    let mut rebuilt = scoped_plan(std::slice::from_ref(&worker(83)), AdmissionScope::Shared);
    assert_eq!(rebuilt.slots.len(), 68);
    rebuilt
        .object_identities
        .insert(PinnedObjectId(83), identity.clone());
    let delta = plan
        .extend_exact(rebuilt)
        .unwrap_or_else(|error| panic!("the same-file migration must not refuse: {error}"));
    assert!(delta.retire.is_empty(), "migration retires nothing");
    assert!(delta.new.is_empty(), "migration allocates nothing");
    assert_eq!(plan.slots.len(), 68);
    assert!(
        !plan
            .slot_unnamed_reasons
            .keys()
            .any(|key| key.object == PinnedObjectId(82)),
        "nothing stays under the superseded pin"
    );
    for slot in &plan.slots {
        assert_eq!(
            slot.object,
            PinnedObjectId(83),
            "cell {} migrates to the new pin",
            slot.index
        );
        assert_eq!(
            slot.names,
            [UNKNOWN_FUNCTION_NAME],
            "cell {} stays unknown",
            slot.index
        );
        let reasons = plan.unnamed_reasons_of(slot);
        assert!(
            reasons.contains(&extra.token()),
            "cell {} keeps the superseded row's reason: {reasons:?}",
            slot.index
        );
        for token in &natural {
            assert!(
                reasons.contains(token),
                "cell {} keeps the returning claim's reason: {reasons:?}",
                slot.index
            );
        }
    }
    plan.validate_slot_index()
        .expect("the partial topology stays clean");
}

/// Same-file pin migration above a retired same-key sibling: the
/// active unknown generation migrates to the new pin while its
/// retired unknown generation keeps rendering under the old pin,
/// so the old pin's entry is copied to the new key, not moved —
/// both generations keep the carried and fresh reasons.
#[test]
fn pin_migration_with_retired_sibling_keeps_reasons_on_both_keys() {
    let identity = test_identity(110, "sha-migrate-sibling-reasons");
    let worker = |pin: u32| {
        let mut module = sole_complete_module();
        module.object = PinnedObjectId(pin);
        module.scanned.key = scanned_key(PinnedObjectId(pin));
        for entry in &mut module.scanned.tables[0].entries {
            entry.object = scanned_key(PinnedObjectId(pin));
        }
        module.entry_objects = vec![vec![PinnedObjectId(pin); 68]];
        module.forward_verified = vec![vec![false; 68]];
        count_only_copy(&module, true)
    };
    let mut plan = scoped_plan(std::slice::from_ref(&worker(110)), AdmissionScope::Shared);
    assert_eq!(plan.slots.len(), 68);
    assert!(
        plan.slots
            .iter()
            .all(|slot| slot.names == [UNKNOWN_FUNCTION_NAME]),
        "pin 110 attaches unknown"
    );
    let natural: Vec<&str> = plan.unnamed_reasons_of(&plan.slots[0]);
    assert!(
        !natural.is_empty(),
        "precondition: the unknown row carries a reason"
    );
    plan.object_identities
        .insert(PinnedObjectId(110), identity.clone());
    // Pin 110 exits, then returns before any revival clearance:
    // the unticketed return takes fresh cells and drops the
    // revival memory, so the active generation sits above its
    // retired same-key generation.
    let retired = plan.rebuild_from_sources(&[], &[], &PinnedObjects::empty());
    plan.extend_exact(retired)
        .unwrap_or_else(|error| panic!("pin 110 exit must not refuse: {error}"));
    assert_eq!(plan.retired_slots.len(), 68, "pin 110 retires");
    let returned = plan.rebuild_from_sources(
        std::slice::from_ref(&worker(110)),
        &[],
        &PinnedObjects::empty(),
    );
    assert!(
        returned.reclaimed.is_empty(),
        "no clearance, no reclaim tickets"
    );
    plan.extend_exact(returned)
        .unwrap_or_else(|error| panic!("pin 110 return must not refuse: {error}"));
    assert_eq!(
        plan.slots.len(),
        136,
        "the unticketed return takes fresh cells"
    );
    assert_eq!(
        plan.retired_slots.len(),
        68,
        "the first generation stays retired"
    );
    assert!(
        plan.retired_keys.is_empty(),
        "the unticketed return drops the revival memory"
    );
    assert!(
        plan.slots
            .iter()
            .all(|slot| slot.names == [UNKNOWN_FUNCTION_NAME]),
        "both generations stay unknown"
    );
    // A second witness proved the same targets unproven another
    // way (extend surgery legitimately unions both tokens onto
    // one key; see mixed_unproven_sources_union_their_reasons).
    let extra = if natural.contains(&UnprovenNames::HeuristicTable.token()) {
        UnprovenNames::SelectionWithoutStandardProof
    } else {
        UnprovenNames::HeuristicTable
    };
    let old_keys: BTreeSet<AttachKey> = plan.slots.iter().map(AttachKey::of).collect();
    assert_eq!(old_keys.len(), 68, "both generations share the old keys");
    for key in &old_keys {
        plan.slot_unnamed_reasons
            .get_mut(key)
            .expect("the unknown row keeps its reason entry")
            .insert(extra);
    }
    // The same file reappears on a new pin with the same offsets:
    // the still-active cells migrate in place, with no retire/new
    // delta, while the retired generation keeps rendering under
    // the old pin.
    let mut rebuilt = scoped_plan(std::slice::from_ref(&worker(111)), AdmissionScope::Shared);
    assert_eq!(rebuilt.slots.len(), 68);
    rebuilt
        .object_identities
        .insert(PinnedObjectId(111), identity.clone());
    let retired_positions: BTreeSet<usize> = plan.retired_slots.iter().copied().collect();
    let delta = plan
        .extend_exact(rebuilt)
        .unwrap_or_else(|error| panic!("the same-file migration must not refuse: {error}"));
    assert!(delta.retire.is_empty(), "migration retires nothing");
    assert!(delta.new.is_empty(), "migration allocates nothing");
    assert_eq!(plan.slots.len(), 136);
    assert_eq!(
        plan.retired_slots, retired_positions,
        "the retired generation stays retired"
    );
    for slot in &plan.slots {
        let expected_pin = if retired_positions.contains(&(slot.index as usize)) {
            110
        } else {
            111
        };
        assert_eq!(
            slot.object,
            PinnedObjectId(expected_pin),
            "cell {} stays on its pin",
            slot.index
        );
        assert_eq!(
            slot.names,
            [UNKNOWN_FUNCTION_NAME],
            "cell {} stays unknown",
            slot.index
        );
        let reasons = plan.unnamed_reasons_of(slot);
        assert!(
            reasons.contains(&extra.token()),
            "cell {} keeps the carried reason: {reasons:?}",
            slot.index
        );
        for token in &natural {
            assert!(
                reasons.contains(token),
                "cell {} keeps the proven reason: {reasons:?}",
                slot.index
            );
        }
    }
    assert!(
        plan.slot_unnamed_reasons
            .keys()
            .any(|key| key.object == PinnedObjectId(111)),
        "the returning key carries reasons"
    );
    assert!(
        plan.slot_unnamed_reasons
            .keys()
            .any(|key| key.object == PinnedObjectId(110)),
        "the retired generation keeps its old-pin entries"
    );
    plan.validate_slot_index()
        .expect("the partial topology stays clean");
}

/// Cross-pin reclaim above a staying retired generation: both
/// generations retire, the same file returns on a new pin, merge
/// tickets the cleared generation, and the reclaim reoccupies it
/// while the forgotten unknown generation keeps rendering under
/// the old pin — so the old pin's entry is copied to the
/// returning key, not moved.
#[test]
fn slot_reclaim_with_staying_retired_generation_keeps_reasons_on_both_keys() {
    let identity = test_identity(120, "sha-reclaim-sibling-reasons");
    let worker = |pin: u32| {
        let mut module = sole_complete_module();
        module.object = PinnedObjectId(pin);
        module.scanned.key = scanned_key(PinnedObjectId(pin));
        for entry in &mut module.scanned.tables[0].entries {
            entry.object = scanned_key(PinnedObjectId(pin));
        }
        module.entry_objects = vec![vec![PinnedObjectId(pin); 68]];
        module.forward_verified = vec![vec![false; 68]];
        count_only_copy(&module, true)
    };
    let mut plan = scoped_plan(std::slice::from_ref(&worker(120)), AdmissionScope::Named);
    assert_eq!(plan.slots.len(), 68);
    assert!(
        plan.slots
            .iter()
            .all(|slot| slot.names == [UNKNOWN_FUNCTION_NAME]),
        "pin 120 attaches unknown"
    );
    let natural: Vec<&str> = plan.unnamed_reasons_of(&plan.slots[0]);
    assert!(
        !natural.is_empty(),
        "precondition: the unknown row carries a reason"
    );
    plan.object_identities
        .insert(PinnedObjectId(120), identity.clone());
    // Pin 120 exits, returns unticketed (fresh cells, memory
    // dropped), then exits again: both generations retire with
    // only the second remembered.
    let retired = plan.rebuild_from_sources(&[], &[], &PinnedObjects::empty());
    plan.extend_exact(retired)
        .unwrap_or_else(|error| panic!("pin 120 exit must not refuse: {error}"));
    assert_eq!(plan.retired_slots.len(), 68, "pin 120 retires");
    let returned = plan.rebuild_from_sources(
        std::slice::from_ref(&worker(120)),
        &[],
        &PinnedObjects::empty(),
    );
    assert!(
        returned.reclaimed.is_empty(),
        "no clearance, no reclaim tickets"
    );
    plan.extend_exact(returned)
        .unwrap_or_else(|error| panic!("pin 120 return must not refuse: {error}"));
    assert_eq!(
        plan.slots.len(),
        136,
        "the unticketed return takes fresh cells"
    );
    assert_eq!(
        plan.retired_slots.len(),
        68,
        "the first generation stays retired"
    );
    assert!(
        plan.retired_keys.is_empty(),
        "the unticketed return drops the revival memory"
    );
    let retired_again = plan.rebuild_from_sources(&[], &[], &PinnedObjects::empty());
    plan.extend_exact(retired_again)
        .unwrap_or_else(|error| panic!("pin 120 exit must not refuse: {error}"));
    assert_eq!(plan.retired_slots.len(), 136, "both generations retire");
    assert_eq!(
        plan.retired_keys.len(),
        68,
        "only the second generation is remembered"
    );
    plan.revivable.clone_from(&plan.retired_keys);
    let staying: BTreeSet<usize> = (0..68usize).collect();
    assert!(
        staying
            .iter()
            .all(|position| plan.retired_slots.contains(position)),
        "the forgotten generation stays retired"
    );
    assert!(
        plan.slots
            .iter()
            .all(|slot| slot.names == [UNKNOWN_FUNCTION_NAME]),
        "both generations stay unknown"
    );
    // A second witness proved the same targets unproven another
    // way (extend surgery legitimately unions both tokens onto
    // one key; see mixed_unproven_sources_union_their_reasons).
    let extra = if natural.contains(&UnprovenNames::HeuristicTable.token()) {
        UnprovenNames::SelectionWithoutStandardProof
    } else {
        UnprovenNames::HeuristicTable
    };
    let old_keys: BTreeSet<AttachKey> = plan.slots.iter().map(AttachKey::of).collect();
    assert_eq!(old_keys.len(), 68, "both generations share the old keys");
    for key in &old_keys {
        plan.slot_unnamed_reasons
            .get_mut(key)
            .expect("the unknown row keeps its reason entry")
            .insert(extra);
    }
    // The same file returns on a new pin: merge tickets the
    // cleared generation and the return reoccupies it in place,
    // while the forgotten generation stays retired underneath.
    let returning = worker(121);
    let identities = BTreeMap::from([(PinnedObjectId(121), identity.clone())]);
    let rebuilt = plan.rebuild_from_sources_with_identities(
        std::slice::from_ref(&returning),
        &[],
        &identities,
    );
    assert_eq!(
        rebuilt.reclaimed.len(),
        68,
        "merge tickets the cleared generation"
    );
    let delta = plan
        .extend_exact(rebuilt)
        .unwrap_or_else(|error| panic!("the unknown return must not refuse: {error}"));
    assert_eq!(delta.new.len(), 68);
    assert!(
        delta
            .new
            .iter()
            .all(|slot| (68..136usize).contains(&(slot.index as usize))),
        "the return reoccupies the cleared cells, never fresh"
    );
    assert_eq!(plan.slots.len(), 136, "no fresh cell burns");
    assert_eq!(
        plan.retired_slots, staying,
        "exactly the forgotten generation stays retired"
    );
    for slot in &plan.slots {
        let expected_pin = if staying.contains(&(slot.index as usize)) {
            120
        } else {
            121
        };
        assert_eq!(
            slot.object,
            PinnedObjectId(expected_pin),
            "cell {} stays on its pin",
            slot.index
        );
        assert_eq!(
            slot.names,
            [UNKNOWN_FUNCTION_NAME],
            "cell {} stays unknown",
            slot.index
        );
        let reasons = plan.unnamed_reasons_of(slot);
        assert!(
            reasons.contains(&extra.token()),
            "cell {} keeps the carried reason: {reasons:?}",
            slot.index
        );
        for token in &natural {
            assert!(
                reasons.contains(token),
                "cell {} keeps the proven reason: {reasons:?}",
                slot.index
            );
        }
    }
    assert!(
        plan.slot_unnamed_reasons
            .keys()
            .any(|key| key.object == PinnedObjectId(121)),
        "the returning key carries reasons"
    );
    assert!(
        plan.slot_unnamed_reasons
            .keys()
            .any(|key| key.object == PinnedObjectId(120)),
        "the staying generation keeps its old-pin entries"
    );
    plan.validate_slot_index()
        .expect("the partial topology stays clean");
}

/// B1: an ambiguous ticketed reclaim must reserve the room later
/// mandatory fresh additions need. The plan holds 2,044 of the 2,112
/// slots with 68 retired semantic cells; the same file returns with a
/// positive identity match under a rival stable module id (so every
/// reclaim would newly merge its cell to ambiguous), and a corroborated
/// 68-endpoint provider is admitted in the same discovery. The 68 fresh
/// indices those reclaims used to take are exactly the room the
/// mandatory provider needs, so the old seen-so-far preference aborts
/// the capture at 2,180 of 2,112. The reclaims reoccupy their retired
/// indices as counted count-only ambiguity instead.
#[test]
fn slot_reclaim_fresh_preference_reserves_mandatory_additions() {
    for (scope, label) in [
        (AdmissionScope::Shared, "shared"),
        (AdmissionScope::Named, "named"),
    ] {
        let filler =
            provider_with_tables(51, "/opt/filler.so", 1, MAX_SLOTS as usize - 68 - 68, true);
        let mut plan = scoped_plan(&[filler.clone(), sole_complete_module()], scope);
        assert_eq!(
            plan.slots.len(),
            MAX_SLOTS as usize - 68,
            "{label}: 1,976 live + 68 retired"
        );
        plan.object_identities
            .insert(PinnedObjectId(42), test_identity(42, "sha-b1-order"));
        let rebuilt =
            plan.rebuild_from_sources(std::slice::from_ref(&filler), &[], &PinnedObjects::empty());
        plan.extend_exact(rebuilt).unwrap();
        assert_eq!(
            plan.retired_slots.len(),
            68,
            "{label}: the generation retires"
        );
        plan.revivable.clone_from(&plan.retired_keys);

        let mut returning = sole_complete_module();
        returning.object = PinnedObjectId(90);
        returning.entry_objects = vec![vec![PinnedObjectId(90); 68]];
        let corroborated = provider_with_tables(91, "/opt/corroborated.so", 1, 68, true);
        let identities = BTreeMap::from([(PinnedObjectId(90), test_identity(42, "sha-b1-order"))]);
        let mut rebuilt = plan.rebuild_from_sources_with_identities(
            &[filler, returning, corroborated],
            &[],
            &identities,
        );
        assert_eq!(
            rebuilt.reclaimed.len(),
            68,
            "{label}: merge tickets the semantic cells"
        );
        // The returning pin resolves to a different stable module id, so
        // every reclaim would newly merge its retired cell to ambiguous.
        let returning_id = ModuleId(
            rebuilt
                .modules
                .iter()
                .chain(plan.modules.iter())
                .map(|module| module.id.0)
                .max()
                .unwrap_or(0)
                + 1,
        );
        for module in &mut rebuilt.modules {
            if module.object == PinnedObjectId(90) {
                module.id = returning_id;
            }
        }
        for slot in &mut rebuilt.slots {
            if slot.object == PinnedObjectId(90) {
                slot.module_ids = vec![returning_id];
            }
        }
        let retired: Vec<usize> = plan.retired_slots.iter().copied().collect();
        let delta = plan
            .extend_exact_with_stable_module_ids(rebuilt)
            .unwrap_or_else(|error| {
                panic!("{label}: a counted ambiguity must not abort the capture: {error}")
            });
        assert_eq!(delta.retire.len(), 0, "{label}: nothing retires");
        assert_eq!(
            delta.new.len(),
            136,
            "{label}: 68 reclaimed + 68 mandatory fresh"
        );
        assert_eq!(
            plan.slots.len(),
            MAX_SLOTS as usize,
            "{label}: the full budget, never more"
        );
        assert_eq!(
            plan.active_slot_count(),
            MAX_SLOTS as usize,
            "{label}: every cell is active"
        );
        assert!(
            plan.retired_slots.is_empty(),
            "{label}: no cell stays retired"
        );
        assert_eq!(
            plan.module_ambiguous, 68,
            "{label}: the rival ownership is counted"
        );
        for position in &retired {
            assert_eq!(
                plan.slots[*position].descriptor_index, 0,
                "{label}: the reclaimed cell is count-only"
            );
            assert!(
                plan.slots[*position].semantic_ambiguous,
                "{label}: the reclaimed cell reports its ambiguity"
            );
            assert_eq!(
                plan.effective_semantics(&plan.slots[*position]),
                SlotSemantics::COUNT_ONLY,
                "{label}: the reclaimed cell is never probed semantically"
            );
        }
        assert_eq!(
            plan.slots
                .iter()
                .filter(|slot| slot.object == PinnedObjectId(91))
                .count(),
            68,
            "{label}: the mandatory provider keeps its 68 fresh cells"
        );
    }
}

/// B1 selection-table variant: a fresh key appended after rival ticketed
/// reclaim keys must keep the only free index. The plan holds 2,111 of
/// 2,112 slots with 68 retired semantic cells, so the selection table's
/// new key is the single mandatory addition and every ambiguous reclaim
/// falls back to its retired index instead of taking that index first.
#[test]
fn selection_table_fresh_key_keeps_room_for_mandatory_addition() {
    let filler = provider_with_tables(51, "/opt/filler.so", 1, MAX_SLOTS as usize - 68 - 1, true);
    let mut plan = scoped_plan(
        &[filler.clone(), sole_complete_module()],
        AdmissionScope::Shared,
    );
    assert_eq!(plan.slots.len(), MAX_SLOTS as usize - 1);
    plan.object_identities.insert(
        PinnedObjectId(42),
        test_identity(42, "sha-b1-selection-order"),
    );
    let rebuilt =
        plan.rebuild_from_sources(std::slice::from_ref(&filler), &[], &PinnedObjects::empty());
    plan.extend_exact(rebuilt).unwrap();
    assert_eq!(plan.retired_slots.len(), 68, "the generation retires");
    plan.revivable.clone_from(&plan.retired_keys);

    let mut returning = sole_complete_module();
    returning.object = PinnedObjectId(90);
    returning.entry_objects = vec![vec![PinnedObjectId(90); 68]];
    let identities = BTreeMap::from([(
        PinnedObjectId(90),
        test_identity(42, "sha-b1-selection-order"),
    )]);
    let mut rebuilt =
        plan.rebuild_from_sources_with_identities(&[filler, returning], &[], &identities);
    assert_eq!(
        rebuilt.reclaimed.len(),
        68,
        "merge tickets the semantic cells"
    );
    let returning_id = ModuleId(
        rebuilt
            .modules
            .iter()
            .chain(plan.modules.iter())
            .map(|module| module.id.0)
            .max()
            .unwrap_or(0)
            + 1,
    );
    for module in &mut rebuilt.modules {
        if module.object == PinnedObjectId(90) {
            module.id = returning_id;
        }
    }
    for slot in &mut rebuilt.slots {
        if slot.object == PinnedObjectId(90) {
            slot.module_ids = vec![returning_id];
        }
    }
    rebuilt
        .add_selection_table(
            &plan,
            returning_id,
            [selection_target(PinnedObjectId(90), 0x8000, "C_Digest")],
        )
        .expect("the fresh selection key fits the last free index");
    let retired: Vec<usize> = plan.retired_slots.iter().copied().collect();
    let delta = plan
        .extend_exact_with_stable_module_ids(rebuilt)
        .unwrap_or_else(|error| panic!("a counted ambiguity must not abort the capture: {error}"));
    assert_eq!(delta.retire.len(), 0, "nothing retires");
    assert_eq!(delta.new.len(), 69, "68 reclaimed + 1 fresh selection key");
    assert_eq!(plan.slots.len(), MAX_SLOTS as usize, "the full budget");
    assert_eq!(
        plan.active_slot_count(),
        MAX_SLOTS as usize,
        "every cell is active"
    );
    assert!(plan.retired_slots.is_empty(), "no cell stays retired");
    assert_eq!(plan.module_ambiguous, 68, "the rival ownership is counted");
    for position in &retired {
        assert_eq!(
            plan.slots[*position].descriptor_index, 0,
            "the reclaimed cell is count-only"
        );
        assert!(
            plan.slots[*position].semantic_ambiguous,
            "the reclaimed cell reports its ambiguity"
        );
    }
    assert_eq!(
        plan.slot_by_key.get(&AttachKey {
            object: PinnedObjectId(90),
            file_offset: 0x8000,
        }),
        Some(&(MAX_SLOTS as usize - 1)),
        "the mandatory selection key keeps the only free index"
    );
    let fresh: Vec<&Slot> = plan
        .slots
        .iter()
        .filter(|slot| slot.file_offset == 0x8000)
        .collect();
    assert_eq!(fresh.len(), 1, "one fresh selection cell");
    assert_eq!(
        fresh[0].names,
        vec!["C_Digest".to_string()],
        "the selection table's own name"
    );
}

/// Two active pins of one file and a third arrival: only one old index
/// may migrate onto the returning key; the other retires honestly.
/// The old search could point two source keys at the same returning
/// slot, leaving one live slot unreachable from the attach index.
#[test]
fn slot_migration_never_reuses_one_active_index_twice() {
    let first = provider_with_tables(82, "/opt/libsofthsm2.so", 1, 68, true);
    let mut second = provider_with_tables(82, "/opt/libsofthsm2.so", 1, 68, true);
    second.object = PinnedObjectId(83);
    second.entry_objects = vec![vec![PinnedObjectId(83); 68]];
    let mut plan = scoped_plan(&[first, second], AdmissionScope::Shared);
    assert_eq!(plan.slots.len(), 136, "both pins admit");
    for object in [82, 83] {
        plan.object_identities
            .insert(PinnedObjectId(object), test_identity(82, "sha-active-twin"));
    }
    let mut returning = provider_with_tables(82, "/opt/libsofthsm2.so", 1, 68, true);
    returning.object = PinnedObjectId(90);
    returning.entry_objects = vec![vec![PinnedObjectId(90); 68]];
    let identities = BTreeMap::from([(PinnedObjectId(90), test_identity(82, "sha-active-twin"))]);
    let rebuilt = plan.rebuild_from_sources_with_identities(
        std::slice::from_ref(&returning),
        &[],
        &identities,
    );
    let delta = plan.extend_exact(rebuilt).unwrap();
    assert_eq!(
        plan.slots
            .iter()
            .filter(|slot| slot.object == PinnedObjectId(90))
            .count(),
        68,
        "the returning pin occupies exactly one set of cells"
    );
    assert_eq!(delta.new.len(), 0, "migration allocates no new cell");
    assert_eq!(
        plan.slots.len(),
        136,
        "one generation migrated, one retired"
    );
    assert_eq!(plan.active_slot_count(), 68, "only the migrated generation");
    plan.validate_slot_index()
        .expect("every active cell stays reachable exactly once");
}

/// Extension fallback, reused cells: a same-file new pin that migrates
/// 68 active cells but also lists 40 fresh ones past the lifetime
/// budget keeps its module on the 68 migrated cells and omits only
/// the 40 fresh cells as a counted growth gap. The migrated cells
/// stay owned — no ownerless active cell — and no attribution is lost.
#[test]
fn fallback_keeps_reused_cells_owned_and_omits_only_fresh_growth() {
    let filler = provider_with_tables(51, "/opt/filler.so", 1, MAX_SLOTS as usize - 68, true);
    let gen1 = provider_with_tables(82, "/opt/libsofthsm2.so", 1, 68, true);
    let mut plan = scoped_plan(&[filler, gen1], AdmissionScope::Shared);
    assert_eq!(plan.slots.len(), MAX_SLOTS as usize);
    plan.object_identities
        .insert(PinnedObjectId(82), test_identity(82, "sha-reused-kept"));
    let mut gen2 = provider_with_tables(82, "/opt/libsofthsm2.so", 1, 108, true);
    gen2.object = PinnedObjectId(83);
    gen2.entry_objects = vec![vec![PinnedObjectId(83); 108]];
    // Fresh snapshot: 108 slots fit on their own; only the lifetime
    // prior makes the extension overflow by the fresh 40.
    let mut rebuilt = scoped_plan(std::slice::from_ref(&gen2), AdmissionScope::Shared);
    assert_eq!(rebuilt.slots.len(), 108);
    rebuilt
        .object_identities
        .insert(PinnedObjectId(83), test_identity(82, "sha-reused-kept"));
    plan.extend_exact(rebuilt).unwrap_or_else(|error| {
        panic!("a reused-cell module must omit its fresh growth, not abort: {error}")
    });
    assert_eq!(plan.slots.len(), MAX_SLOTS as usize, "no capacity growth");
    let omission = refusal_of(&plan, "/opt/libsofthsm2.so").expect("a counted gap");
    assert!(
        is_growth_omission(&omission.reason),
        "continuing growth omits, never refuses whole: {}",
        omission.reason
    );
    assert_eq!(
        growth_omitted_count(&omission.reason),
        Some(40),
        "the gap counts the fresh cells only: {}",
        omission.reason
    );
    assert!(
        omission.reason.contains("kept its 68 attached"),
        "the gap names the kept cells: {}",
        omission.reason
    );
    assert_eq!(plan.modules_skipped.len(), 1);
    let module = plan
        .modules
        .iter()
        .find(|module| module.object == PinnedObjectId(83))
        .expect("the returning module stays admitted")
        .id;
    let migrated: Vec<u32> = plan
        .slots
        .iter()
        .filter(|slot| slot.object == PinnedObjectId(83))
        .map(|slot| slot.index)
        .collect();
    assert_eq!(migrated.len(), 68, "the 68 cells migrate");
    for index in migrated {
        assert!(plan.is_active(index), "cell {index} stays active");
        assert_eq!(
            plan.slots[index as usize].module_ids,
            [module],
            "no ownerless active cell: {index}"
        );
        assert_eq!(
            plan.module_of_slot(index),
            Some(module),
            "the migrated cell keeps its attribution: {index}"
        );
    }
    plan.validate_slot_index()
        .expect("the partial topology stays clean");
}

/// Extension fallback, minimal drop: with 100 lifetime slots free and
/// two new 60-endpoint providers past them, the fallback refuses only
/// the last-admitted one and admits the other. Refusing both would
/// drop a provider that fits.
#[test]
fn fallback_refuses_only_the_last_admitted_new_module_when_it_fits() {
    let filler = provider_with_tables(51, "/opt/filler.so", 1, 1952, true);
    let old = provider_with_tables(53, "/opt/old.so", 1, 60, true);
    let mut plan = scoped_plan(&[filler.clone(), old], AdmissionScope::Named);
    assert_eq!(plan.slots.len(), 2012);
    let rebuilt =
        plan.rebuild_from_sources(std::slice::from_ref(&filler), &[], &PinnedObjects::empty());
    plan.extend_exact(rebuilt).unwrap();
    assert_eq!(plan.retired_slots.len(), 60);
    let a = provider_with_tables(60, "/opt/a.so", 1, 60, true);
    let b = provider_with_tables(61, "/opt/b.so", 1, 60, true);
    // Fresh snapshot: 2,072 slots fit on their own; only the lifetime
    // prior makes the extension overflow by the second provider.
    let rebuilt = scoped_plan(&[filler, a, b], AdmissionScope::Named);
    assert_eq!(rebuilt.slots.len(), 2072);
    plan.extend_exact(rebuilt)
        .unwrap_or_else(|error| panic!("one fitting provider must admit, not abort: {error}"));
    assert_eq!(plan.slots.len(), 2072);
    assert_eq!(plan.active_slot_count(), 2012);
    assert_eq!(
        slots_of(&plan, 60),
        60,
        "the first-admitted provider fits and stays"
    );
    assert_eq!(
        slots_of(&plan, 61),
        0,
        "the last-admitted provider is refused"
    );
    assert!(refusal_of(&plan, "/opt/a.so").is_none());
    let refused = refusal_of(&plan, "/opt/b.so").expect("B is a counted refusal");
    let kinds: Vec<RefusalKind> = plan
        .refused_modules_typed()
        .filter(|(object, _, _)| *object == PinnedObjectId(61))
        .map(|(_, _, kind)| kind)
        .collect();
    assert_eq!(kinds, [RefusalKind::CapacityWhole]);
    assert_eq!(
        whole_refusal_needed_count(&refused.reason),
        Some(60),
        "the refusal counts its demand: {}",
        refused.reason
    );
    assert_eq!(plan.modules_skipped.len(), 1);
    plan.validate_slot_index()
        .expect("the partial topology stays clean");
}

/// Extension fallback, existing growth: a provider already admitted
/// on 1,000 endpoints that grows to 1,101 past the lifetime budget
/// keeps its 1,000 attached cells and omits the 101 fresh ones as a
/// counted growth gap. The extension never aborts for a capacity
/// shortfall.
#[test]
fn extension_omits_an_existing_module_s_growth_instead_of_aborting() {
    use crate::discovery::scan::ScannedEntry;

    let others = provider_with_tables(50, "/opt/others.so", 1, 944, true);
    let grown = provider_with_tables(52, "/opt/grown.so", 1, 1000, true);
    let retired = provider_with_tables(53, "/opt/retired.so", 1, 68, true);
    let mut plan = scoped_plan(
        &[others.clone(), grown.clone(), retired],
        AdmissionScope::Named,
    );
    assert_eq!(plan.slots.len(), 2012);
    let rebuilt = plan.rebuild_from_sources(
        &[others.clone(), grown.clone()],
        &[],
        &PinnedObjects::empty(),
    );
    plan.extend_exact(rebuilt).unwrap();
    assert_eq!(plan.retired_slots.len(), 68);
    let mut grown_plus = grown;
    let fresh: Vec<ScannedEntry> = (0..101u64)
        .map(|entry| ScannedEntry {
            name: "C_Sign",
            object: grown_plus.scanned.key,
            object_path: grown_plus.scanned.path.clone(),
            file_offset: 1000 * 8 + entry * 8,
        })
        .collect();
    grown_plus.scanned.tables[0].entries.extend(fresh);
    grown_plus.entry_objects = vec![vec![grown_plus.object; 1101]];
    grown_plus.forward_verified = vec![vec![false; 1101]];
    // Fresh snapshot: 2,045 slots fit on their own; only the lifetime
    // prior makes the extension overflow by the fresh growth.
    let rebuilt = scoped_plan(&[others, grown_plus], AdmissionScope::Named);
    assert_eq!(rebuilt.slots.len(), 2045);
    let delta = plan
        .extend_exact(rebuilt)
        .unwrap_or_else(|error| panic!("existing growth must omit, never abort: {error}"));
    assert!(delta.new.is_empty(), "no fresh cell attaches: {delta:?}");
    assert_eq!(plan.slots.len(), 2012, "no capacity growth");
    assert_eq!(
        slots_of(&plan, 52),
        1000,
        "the grown module keeps its cells"
    );
    let omission = refusal_of(&plan, "/opt/grown.so").expect("the growth is a counted gap");
    assert!(
        is_growth_omission(&omission.reason),
        "existing growth omits, never refuses whole: {}",
        omission.reason
    );
    assert_eq!(
        growth_omitted_count(&omission.reason),
        Some(101),
        "the gap counts the fresh cells: {}",
        omission.reason
    );
    assert!(
        omission.reason.contains("kept its 1000 attached"),
        "the gap names the kept cells: {}",
        omission.reason
    );
    assert_eq!(plan.modules_skipped.len(), 1);
    plan.validate_slot_index()
        .expect("the partial topology stays clean");
}

/// Extension fallback, re-admission (tier-3 review of port3): with 100
/// lifetime slots free, an existing module growing by 101 past them and
/// a new 50-endpoint module, shedding the new module whole first and
/// then the whole growth over-refuses (151 shed where 101 suffice).
/// Once the plan fits, the fallback re-admits whole-refused victims in
/// admission order: the 50-endpoint module fits beside the omitted
/// growth, so it stays admitted and only the growth gap is recorded.
#[test]
fn fallback_readmits_a_whole_refused_module_once_the_plan_fits() {
    use crate::discovery::scan::ScannedEntry;

    let others = provider_with_tables(50, "/opt/others.so", 1, 944, true);
    let grown = provider_with_tables(52, "/opt/grown.so", 1, 1000, true);
    let retired = provider_with_tables(53, "/opt/retired.so", 1, 68, true);
    let mut plan = scoped_plan(
        &[others.clone(), grown.clone(), retired],
        AdmissionScope::Named,
    );
    assert_eq!(plan.slots.len(), 2012);
    let rebuilt = plan.rebuild_from_sources(
        &[others.clone(), grown.clone()],
        &[],
        &PinnedObjects::empty(),
    );
    plan.extend_exact(rebuilt).unwrap();
    assert_eq!(plan.retired_slots.len(), 68);
    let mut grown_plus = grown;
    let fresh: Vec<ScannedEntry> = (0..101u64)
        .map(|entry| ScannedEntry {
            name: "C_Sign",
            object: grown_plus.scanned.key,
            object_path: grown_plus.scanned.path.clone(),
            file_offset: 1000 * 8 + entry * 8,
        })
        .collect();
    grown_plus.scanned.tables[0].entries.extend(fresh);
    grown_plus.entry_objects = vec![vec![grown_plus.object; 1101]];
    grown_plus.forward_verified = vec![vec![false; 1101]];
    let new = provider_with_tables(60, "/opt/new.so", 1, 50, true);
    // Fresh snapshot: 2,095 slots fit on their own; only the lifetime
    // prior makes the extension overflow.
    let rebuilt = scoped_plan(&[others, grown_plus, new], AdmissionScope::Named);
    assert_eq!(rebuilt.slots.len(), 2095);
    plan.extend_exact(rebuilt)
        .unwrap_or_else(|error| panic!("a fitting module must admit, not abort: {error}"));
    assert_eq!(
        slots_of(&plan, 60),
        50,
        "the whole-refused module is re-admitted once the plan fits"
    );
    assert_eq!(
        slots_of(&plan, 52),
        1000,
        "the grown module keeps its cells"
    );
    let omission = refusal_of(&plan, "/opt/grown.so").expect("the growth is a counted gap");
    assert!(
        is_growth_omission(&omission.reason),
        "existing growth omits, never refuses whole: {}",
        omission.reason
    );
    assert_eq!(
        growth_omitted_count(&omission.reason),
        Some(101),
        "the gap counts the fresh cells: {}",
        omission.reason
    );
    assert!(
        refusal_of(&plan, "/opt/new.so").is_none(),
        "the re-admitted module carries no refusal: {:?}",
        plan.modules_skipped
    );
    assert_eq!(plan.modules_skipped.len(), 1);
    assert_eq!(plan.slots.len(), 2062, "only the fitting demand attaches");
    plan.validate_slot_index()
        .expect("the partial topology stays clean");
}

/// Reclaim flip, both orders (tier-3 review of port3, option (b)): a
/// key remembers one count-only and one semantic retired generation,
/// and an exact-shape return reoccupies its own generation first — so
/// semantic legs stay semantic while the key never holds more than two
/// generations (136 slots). The first count-only leg forward-flips onto
/// the retired semantic cells; the first semantic leg back takes fresh
/// cells while the budget has room, and every later leg reoccupies its
/// exact retired generation instead of burning fresh slots.
#[test]
fn alternating_semantic_and_count_only_returns_reuse_two_generations() {
    let semantic = sole_complete_module();
    let count_only = count_only_copy(&semantic, false);
    let mut plan = scoped_plan(std::slice::from_ref(&semantic), AdmissionScope::Shared);
    assert_eq!(plan.slots.len(), 68);
    let legs = [
        &count_only,
        &semantic,
        &count_only,
        &semantic,
        &count_only,
        &semantic,
    ];
    for (cycle, returning) in legs.into_iter().enumerate() {
        let rebuilt = plan.rebuild_from_sources(&[], &[], &PinnedObjects::empty());
        plan.extend_exact(rebuilt).unwrap();
        plan.revivable.clone_from(&plan.retired_keys);
        let rebuilt = plan.rebuild_from_sources(
            std::slice::from_ref(returning),
            &[],
            &PinnedObjects::empty(),
        );
        assert_eq!(
            rebuilt.reclaimed.len(),
            68,
            "cycle {cycle}: merge tickets the return"
        );
        let delta = plan.extend_exact(rebuilt).unwrap_or_else(|error| {
            panic!("cycle {cycle}: a same-key return must not refuse: {error}")
        });
        assert_eq!(delta.new.len(), 68, "cycle {cycle}: new links attach");
        let returning_semantic = cycle % 2 == 1;
        if cycle == 0 {
            assert!(
                delta.new.iter().all(|slot| (slot.index as usize) < 68),
                "cycle {cycle}: the first count-only leg forward-flips onto the retired semantic cells"
            );
            assert!(
                delta
                    .new
                    .iter()
                    .all(|slot| slot.descriptor_index == 0 && !slot.semantic_authorized),
                "cycle {cycle}: a count-only return stays count-only"
            );
            assert_eq!(
                plan.slots.len(),
                68,
                "cycle {cycle}: the forward flip burns no fresh slot"
            );
        } else if cycle == 1 {
            assert!(
                delta.new.iter().all(|slot| (slot.index as usize) >= 68),
                "cycle {cycle}: the first semantic leg back takes fresh cells while the budget has room"
            );
            assert!(
                delta
                    .new
                    .iter()
                    .all(|slot| slot.descriptor_index != 0 && slot.semantic_authorized),
                "cycle {cycle}: a semantic return with room stays semantic"
            );
            assert_eq!(
                plan.slots.len(),
                136,
                "cycle {cycle}: the second generation lands"
            );
        } else {
            assert!(
                delta.new.iter().all(|slot| (slot.index as usize) < 136),
                "cycle {cycle}: reoccupied, never fresh"
            );
            if returning_semantic {
                assert!(
                    delta
                        .new
                        .iter()
                        .all(|slot| slot.descriptor_index != 0 && slot.semantic_authorized),
                    "cycle {cycle}: a semantic return onto its exact retired generation stays semantic"
                );
            } else {
                assert!(
                    delta
                        .new
                        .iter()
                        .all(|slot| slot.descriptor_index == 0 && !slot.semantic_authorized),
                    "cycle {cycle}: a count-only return onto its exact retired generation stays count-only"
                );
            }
            assert_eq!(
                plan.slots.len(),
                136,
                "cycle {cycle}: bounded at two generations"
            );
        }
        assert_eq!(plan.active_slot_count(), 68, "cycle {cycle}");
        assert!(
            plan.modules_skipped.is_empty(),
            "cycle {cycle}: no refusal and no lowering with room: {:?}",
            plan.modules_skipped
        );
    }
    plan.validate_slot_index()
        .expect("the partial topology stays clean");
}

/// Reclaim across workers (tier-3 review of port3, option (b)): the
/// first of 32 sequential same-file workers is downgraded to
/// count-only while active by a transient co-claimant and then
/// retired; the next semantic worker takes fresh cells while the
/// budget has room, and every later one reoccupies that exact
/// semantic generation — so all 32 stay semantic within 136 slots
/// (two generations) and nothing refuses.
#[test]
fn thirty_two_sequential_workers_stay_bounded_without_refusal() {
    let identity = test_identity(7, "sha-thirty-two-workers");
    let names: Vec<&'static str> = pkcs11_module::FUNCTION_LIST_FIELDS
        .iter()
        .map(|field| field.name)
        .collect();
    let worker = |pin: u32| {
        let mut module = sole_complete_module();
        module.object = PinnedObjectId(pin);
        module.scanned.key = scanned_key(PinnedObjectId(pin));
        for entry in &mut module.scanned.tables[0].entries {
            entry.object = scanned_key(PinnedObjectId(pin));
        }
        module.entry_objects = vec![vec![PinnedObjectId(pin); 68]];
        module.forward_verified = vec![vec![false; 68]];
        module
    };
    let mut plan = scoped_plan(&[], AdmissionScope::Named);
    for nurse in 0..32u32 {
        let pin = 100 + nurse;
        let generation = worker(pin);
        // Arrive semantic.
        let identities = BTreeMap::from([(PinnedObjectId(pin), identity.clone())]);
        let rebuilt = plan.rebuild_from_sources_with_identities(
            std::slice::from_ref(&generation),
            &[],
            &identities,
        );
        if nurse == 0 {
            assert!(rebuilt.reclaimed.is_empty(), "the first worker is fresh");
        } else {
            assert_eq!(
                rebuilt.reclaimed.len(),
                68,
                "worker {nurse}: merge tickets the return"
            );
        }
        let delta = plan
            .extend_exact(rebuilt)
            .unwrap_or_else(|error| panic!("worker {nurse} arrival must not refuse: {error}"));
        assert_eq!(delta.new.len(), 68, "worker {nurse}");
        if nurse != 0 {
            assert!(
                delta
                    .new
                    .iter()
                    .all(|slot| slot.descriptor_index != 0 && slot.semantic_authorized),
                "worker {nurse}: a semantic return with room stays semantic"
            );
            if nurse == 1 {
                assert!(
                    delta.new.iter().all(|slot| (slot.index as usize) >= 68),
                    "worker {nurse}: the first return past the count-only generation takes fresh cells"
                );
            } else {
                assert!(
                    delta.new.iter().all(|slot| (slot.index as usize) < 136),
                    "worker {nurse}: later returns reoccupy the semantic generation"
                );
            }
        }
        assert!(
            plan.modules_skipped.is_empty(),
            "worker {nurse}: no refusal: {:?}",
            plan.modules_skipped
        );
        assert!(
            plan.slots.len() <= 136,
            "worker {nurse}: bounded, got {}",
            plan.slots.len()
        );
        if nurse == 0 {
            // Downgraded to count-only while active: a transient rival
            // co-claims every target with the same names, so the shared
            // slots go count-only and ambiguous, and the kept path
            // replaces instead of carrying the semantic descriptors.
            let targets: Vec<(&'static str, u32, u64)> = names
                .iter()
                .enumerate()
                .map(|(index, name)| (*name, pin, 0x1000 + index as u64 * 8))
                .collect();
            let mut forward = provider_with_tables(200, "/opt/forward.so", 1, 68, false);
            replace_table_targets(&mut forward, 0, &targets);
            for entry in &mut forward.scanned.tables[0].entries {
                entry.object_path = generation.scanned.path.clone();
            }
            let downgraded = count_only_copy(&generation, true);
            let rebuilt =
                plan.rebuild_from_sources(&[downgraded, forward], &[], &PinnedObjects::empty());
            let delta = plan.extend_exact(rebuilt).unwrap_or_else(|error| {
                panic!("worker {nurse} downgrade must not refuse: {error}")
            });
            assert_eq!(
                delta.replace.len(),
                68,
                "the active semantic generation lowers"
            );
            assert!(
                plan.slots.iter().all(|slot| slot.descriptor_index == 0),
                "worker {nurse}: every cell is count-only"
            );
        }
        // Exit.
        let rebuilt = plan.rebuild_from_sources(&[], &[], &PinnedObjects::empty());
        plan.extend_exact(rebuilt)
            .unwrap_or_else(|error| panic!("worker {nurse} exit must not refuse: {error}"));
        assert_eq!(
            plan.retired_slots.len(),
            if nurse == 0 { 68 } else { 136 },
            "worker {nurse}: the retired generations stay retired"
        );
        plan.revivable.clone_from(&plan.retired_keys);
    }
    assert_eq!(
        plan.slots.len(),
        136,
        "two generations: the retired count-only first worker and the rotating semantic one"
    );
    assert_eq!(plan.retired_slots.len(), 136);
    assert_eq!(plan.active_slot_count(), 0);
    assert!(plan.modules_skipped.is_empty());
    plan.validate_slot_index()
        .expect("the partial topology stays clean");
}

/// RV-ST6 (tier-3 review of port3): a provider that first attaches
/// count-only (export names known, scan unfinished) and retires, then
/// returns fully semantic with room to spare, attaches semantic on
/// fresh cells — it never downgrades onto its own retired count-only
/// generation. Only true capacity may lower a semantic return.
#[test]
fn count_only_first_semantic_return_with_room_stays_semantic() {
    let semantic = sole_complete_module();
    let count_only = count_only_copy(&semantic, false);
    let mut plan = scoped_plan(std::slice::from_ref(&count_only), AdmissionScope::Shared);
    assert_eq!(plan.slots.len(), 68);
    assert!(
        plan.slots
            .iter()
            .all(|slot| slot.descriptor_index == 0 && !slot.semantic_authorized),
        "the first generation attaches count-only"
    );
    let rebuilt = plan.rebuild_from_sources(&[], &[], &PinnedObjects::empty());
    plan.extend_exact(rebuilt).unwrap();
    assert_eq!(plan.retired_slots.len(), 68);
    plan.revivable.clone_from(&plan.retired_keys);
    let rebuilt = plan.rebuild_from_sources(
        std::slice::from_ref(&semantic),
        &[],
        &PinnedObjects::empty(),
    );
    assert_eq!(
        rebuilt.reclaimed.len(),
        68,
        "merge tickets the reverse flip"
    );
    let delta = plan
        .extend_exact(rebuilt)
        .unwrap_or_else(|error| panic!("a same-key return must not refuse: {error}"));
    assert_eq!(delta.new.len(), 68, "new links attach");
    assert!(
        delta.new.iter().all(|slot| (slot.index as usize) >= 68),
        "the semantic return takes fresh cells, never its retired count-only ones: {:?}",
        delta.new.iter().map(|slot| slot.index).collect::<Vec<_>>()
    );
    assert!(
        delta
            .new
            .iter()
            .all(|slot| slot.descriptor_index != 0 && slot.semantic_authorized),
        "the return stays semantic"
    );
    assert_eq!(plan.slots.len(), 136);
    assert_eq!(plan.active_slot_count(), 68);
    assert_eq!(
        plan.retired_slots.len(),
        68,
        "the count-only generation stays retired"
    );
    assert!(
        plan.modules_skipped.is_empty(),
        "no refusal and no lowering with room: {:?}",
        plan.modules_skipped
    );
    assert_eq!(
        plan.slots
            .iter()
            .filter(|slot| plan.is_active(slot.index) && !slot.semantic_authorized)
            .count(),
        0,
        "no active cell is left unverified"
    );
    plan.validate_slot_index()
        .expect("the partial topology stays clean");
}

/// At-capacity reverse flip (tier-3 review of port3): with the
/// lifetime budget full and no exact-shape retired generation, a
/// returning semantic provider reoccupies its retired count-only
/// cells instead of refusing — and the lowering is recorded as one
/// counted capacity lowering. The reoccupied cells stay count-only
/// and unauthorized, so they still count as semantically unverified
/// slots; the record is the counted gap, never a refusal.
#[test]
fn semantic_return_at_capacity_reoccupies_count_only_with_a_counted_lowering() {
    let filler = provider_with_tables(51, "/opt/filler.so", 1, MAX_SLOTS as usize - 68, true);
    let count_only = count_only_copy(&sole_complete_module(), false);
    let mut plan = scoped_plan(&[filler.clone(), count_only], AdmissionScope::Shared);
    assert_eq!(plan.slots.len(), MAX_SLOTS as usize);
    let rebuilt =
        plan.rebuild_from_sources(std::slice::from_ref(&filler), &[], &PinnedObjects::empty());
    plan.extend_exact(rebuilt).unwrap();
    assert_eq!(plan.retired_slots.len(), 68);
    plan.revivable.clone_from(&plan.retired_keys);
    let semantic = sole_complete_module();
    let rebuilt = plan.rebuild_from_sources(&[filler, semantic], &[], &PinnedObjects::empty());
    assert_eq!(
        rebuilt.reclaimed.len(),
        68,
        "merge tickets the reverse flip"
    );
    assert!(
        rebuilt.modules_skipped.is_empty(),
        "the ticketed return is admitted: {:?}",
        rebuilt.modules_skipped
    );
    let retired: Vec<usize> = plan.retired_slots.iter().copied().collect();
    let unverified = plan.semantic_unverified_slot_count();
    let delta = plan
        .extend_exact(rebuilt)
        .unwrap_or_else(|error| panic!("the at-capacity flip must not refuse: {error}"));
    assert_eq!(delta.new.len(), 68, "new links attach");
    assert!(
        delta
            .new
            .iter()
            .all(|slot| retired.contains(&(slot.index as usize))),
        "the return reoccupies its retired cells, never fresh ones"
    );
    assert!(
        delta
            .new
            .iter()
            .all(|slot| slot.descriptor_index == 0 && !slot.semantic_authorized),
        "at capacity the flip attaches count-only"
    );
    assert_eq!(plan.slots.len(), MAX_SLOTS as usize);
    assert!(plan.retired_slots.is_empty());
    assert_eq!(plan.modules_skipped.len(), 1, "one counted lowering");
    let record = &plan.modules_skipped[0];
    assert_eq!(record.subject, "/opt/p11.so");
    assert!(
        is_capacity_lowering(&record.reason),
        "the record names the capacity lowering: {}",
        record.reason
    );
    assert!(
        record.reason.contains("68 semantic endpoints"),
        "the record counts the lowered cells: {}",
        record.reason
    );
    assert!(
        is_partial_coverage(&record.reason),
        "partial coverage, never a whole refusal: {}",
        record.reason
    );
    let kinds: Vec<RefusalKind> = plan
        .refused_modules_typed()
        .map(|(_, _, kind)| kind)
        .collect();
    assert_eq!(kinds, [RefusalKind::CapacityLowering]);
    assert_eq!(whole_refusal_needed_count(&record.reason), None);
    assert!(!is_growth_omission(&record.reason));
    assert_eq!(
        plan.semantic_unverified_slot_count(),
        unverified,
        "the lowered cells stay semantically unverified: counted, never refused"
    );
    plan.validate_slot_index()
        .expect("the partial topology stays clean");
}

/// Cross-ID reverse flip without latched ambiguity (tier-3 review of
/// port3, option (b)): the first of three same-file workers attaches
/// count-only and retires; the next semantic worker takes fresh cells
/// while the budget has room, and the third reoccupies that exact
/// semantic generation. No co-claimant is involved, so no aggregate
/// owner latches ambiguous anywhere — the flip-flop is pinned purely.
#[test]
fn cross_id_semantic_return_with_room_stays_semantic_without_ambiguity() {
    let identity = test_identity(7, "sha-cross-id-flip");
    let worker = |pin: u32| {
        let mut module = sole_complete_module();
        module.object = PinnedObjectId(pin);
        module.scanned.key = scanned_key(PinnedObjectId(pin));
        for entry in &mut module.scanned.tables[0].entries {
            entry.object = scanned_key(PinnedObjectId(pin));
        }
        module.entry_objects = vec![vec![PinnedObjectId(pin); 68]];
        module.forward_verified = vec![vec![false; 68]];
        module
    };
    let mut plan = scoped_plan(&[], AdmissionScope::Named);
    // Worker 0 arrives count-only and retires.
    let first = count_only_copy(&worker(100), false);
    let identities = BTreeMap::from([(PinnedObjectId(100), identity.clone())]);
    let rebuilt =
        plan.rebuild_from_sources_with_identities(std::slice::from_ref(&first), &[], &identities);
    assert!(rebuilt.reclaimed.is_empty(), "the first worker is fresh");
    let delta = plan
        .extend_exact(rebuilt)
        .unwrap_or_else(|error| panic!("worker 0 arrival must not refuse: {error}"));
    assert_eq!(delta.new.len(), 68, "worker 0");
    assert!(
        plan.slots
            .iter()
            .all(|slot| slot.descriptor_index == 0 && !slot.semantic_authorized),
        "worker 0 attaches count-only"
    );
    let rebuilt = plan.rebuild_from_sources(&[], &[], &PinnedObjects::empty());
    plan.extend_exact(rebuilt)
        .unwrap_or_else(|error| panic!("worker 0 exit must not refuse: {error}"));
    assert_eq!(plan.retired_slots.len(), 68, "worker 0");
    plan.revivable.clone_from(&plan.retired_keys);
    // Worker 1 returns semantic with room: fresh cells, still semantic.
    let identities = BTreeMap::from([(PinnedObjectId(101), identity.clone())]);
    let rebuilt = plan.rebuild_from_sources_with_identities(
        std::slice::from_ref(&worker(101)),
        &[],
        &identities,
    );
    assert_eq!(
        rebuilt.reclaimed.len(),
        68,
        "worker 1: merge tickets the cross-ID reverse flip"
    );
    let delta = plan
        .extend_exact(rebuilt)
        .unwrap_or_else(|error| panic!("worker 1 arrival must not refuse: {error}"));
    assert_eq!(delta.new.len(), 68, "worker 1");
    assert!(
        delta.new.iter().all(|slot| (slot.index as usize) >= 68),
        "worker 1 takes fresh cells: {:?}",
        delta.new.iter().map(|slot| slot.index).collect::<Vec<_>>()
    );
    assert!(
        delta
            .new
            .iter()
            .all(|slot| slot.descriptor_index != 0 && slot.semantic_authorized),
        "worker 1 stays semantic"
    );
    assert_eq!(plan.slots.len(), 136, "worker 1");
    assert!(
        plan.modules_skipped.is_empty(),
        "worker 1: no refusal: {:?}",
        plan.modules_skipped
    );
    // Worker 1 retires; worker 2 reoccupies its exact semantic generation.
    let rebuilt = plan.rebuild_from_sources(&[], &[], &PinnedObjects::empty());
    plan.extend_exact(rebuilt)
        .unwrap_or_else(|error| panic!("worker 1 exit must not refuse: {error}"));
    plan.revivable.clone_from(&plan.retired_keys);
    let identities = BTreeMap::from([(PinnedObjectId(102), identity.clone())]);
    let rebuilt = plan.rebuild_from_sources_with_identities(
        std::slice::from_ref(&worker(102)),
        &[],
        &identities,
    );
    assert_eq!(
        rebuilt.reclaimed.len(),
        68,
        "worker 2: merge tickets the cross-ID exact return"
    );
    let delta = plan
        .extend_exact(rebuilt)
        .unwrap_or_else(|error| panic!("worker 2 arrival must not refuse: {error}"));
    assert_eq!(delta.new.len(), 68, "worker 2");
    assert!(
        delta.new.iter().all(|slot| (slot.index as usize) < 136),
        "worker 2 reoccupies the semantic generation: {:?}",
        delta.new.iter().map(|slot| slot.index).collect::<Vec<_>>()
    );
    assert!(
        delta
            .new
            .iter()
            .all(|slot| slot.descriptor_index != 0 && slot.semantic_authorized),
        "worker 2 stays semantic"
    );
    assert_eq!(plan.slots.len(), 136, "worker 2");
    assert!(
        plan.modules_skipped.is_empty(),
        "worker 2: no refusal: {:?}",
        plan.modules_skipped
    );
    assert!(
        plan.aggregate_owners
            .iter()
            .all(|owner| !matches!(owner, AggregateOwner::Ambiguous)),
        "no cell latches ambiguous: {:?}",
        plan.aggregate_owners
    );
    for slot in &plan.slots {
        assert!(
            !slot.semantic_ambiguous,
            "slot {} reports no ambiguity",
            slot.index
        );
    }
    plan.validate_slot_index()
        .expect("the partial topology stays clean");
}

/// I-B (tier-3 review of port3 fix1, rv1 m2): after a fallback whole
/// refusal, a surviving sole-owner cell reads sole-owned again. The
/// provider's 60 cells are shared with a forwarder in the snapshot;
/// the extension needs 110 cells with 100 free, so the fallback
/// refuses the forwarder whole and strips its ids — and must
/// recompute the survivors' owners from their remaining module ids
/// instead of copying the shared-cell ambiguity forward.
#[test]
fn fallback_shed_recomputes_surviving_owners_after_a_whole_refusal() {
    let filler = provider_with_tables(51, "/opt/filler.so", 1, 1952, true);
    let old = provider_with_tables(53, "/opt/old.so", 1, 60, true);
    let mut plan = scoped_plan(&[filler, old], AdmissionScope::Named);
    assert_eq!(plan.slots.len(), 2012, "100 lifetime slots free");
    let provider = provider_with_tables(60, "/opt/p.so", 1, 60, true);
    let mut forwarding = provider_with_tables(61, "/opt/f.so", 2, 50, true);
    let targets: Vec<(&'static str, u32, u64)> =
        (0..60u64).map(|index| ("C_Sign", 60, index * 8)).collect();
    replace_table_targets(&mut forwarding, 1, &targets);
    // Fresh snapshot: 110 slots fit on their own; only the lifetime
    // prior makes the 110-addition extension overflow by 10.
    let rebuilt = scoped_plan(&[provider, forwarding], AdmissionScope::Named);
    assert_eq!(rebuilt.slots.len(), 110);
    assert!(
        rebuilt
            .slots
            .iter()
            .filter(|slot| slot.module_ids.len() == 2)
            .count()
            == 60,
        "the provider cells are shared with the forwarder"
    );
    plan.extend_exact(rebuilt)
        .unwrap_or_else(|error| panic!("the surviving provider must admit, not abort: {error}"));
    let refused = refusal_of(&plan, "/opt/f.so").expect("F is a counted refusal");
    let kinds: Vec<RefusalKind> = plan
        .refused_modules_typed()
        .filter(|(object, _, _)| *object == PinnedObjectId(61))
        .map(|(_, _, kind)| kind)
        .collect();
    assert_eq!(kinds, [RefusalKind::CapacityWhole]);
    assert_eq!(
        whole_refusal_needed_count(&refused.reason),
        Some(110),
        "the refusal counts the forwarder demand: {}",
        refused.reason
    );
    assert_eq!(
        slots_of(&plan, 60),
        60,
        "the surviving provider keeps its cells"
    );
    let module = plan
        .modules
        .iter()
        .find(|module| module.object == PinnedObjectId(60))
        .expect("the surviving provider stays admitted")
        .id;
    for slot in plan
        .slots
        .iter()
        .filter(|slot| slot.object == PinnedObjectId(60))
    {
        assert_eq!(
            slot.module_ids,
            [module],
            "cell {} is sole-owned after the shed",
            slot.index
        );
        assert_eq!(
            plan.module_of_slot(slot.index),
            Some(module),
            "cell {} reads sole-owned, not ambiguous",
            slot.index
        );
    }
    assert_eq!(
        plan.module_ambiguous, 0,
        "no surviving cell latches ambiguity"
    );
    assert_eq!(plan.active_slot_count(), 60);
    plan.validate_slot_index()
        .expect("the partial topology stays clean");
}

/// m-c (tier-3 review of port3 fix2): after a fallback whole
/// refusal, a surviving sole-owner cell with unaliased names sheds
/// the ambiguity the shed removed with the co-owner. The shared
/// snapshot cells carry the mark (unauthorized scan tables, so
/// every reader refuses on authorization first — the stale mark is
/// unobservable there); the shed clears it alongside the owner
/// recompute instead of leaving it stale.
#[test]
fn fallback_shed_clears_ambiguity_on_single_owner_unaliased_cells() {
    let filler = provider_with_tables(51, "/opt/filler.so", 1, 1952, true);
    let old = provider_with_tables(53, "/opt/old.so", 1, 60, true);
    let mut plan = scoped_plan(&[filler, old], AdmissionScope::Named);
    assert_eq!(plan.slots.len(), 2012, "100 lifetime slots free");
    let provider = provider_with_tables(60, "/opt/p.so", 1, 60, true);
    let mut forwarding = provider_with_tables(61, "/opt/f.so", 2, 50, true);
    let targets: Vec<(&'static str, u32, u64)> =
        (0..60u64).map(|index| ("C_Sign", 60, index * 8)).collect();
    replace_table_targets(&mut forwarding, 1, &targets);
    let rebuilt = scoped_plan(&[provider, forwarding], AdmissionScope::Named);
    assert_eq!(rebuilt.slots.len(), 110);
    let shared: Vec<_> = rebuilt
        .slots
        .iter()
        .filter(|slot| slot.module_ids.len() == 2)
        .collect();
    assert_eq!(
        shared.len(),
        60,
        "the provider cells are shared with the forwarder"
    );
    for slot in &shared {
        assert!(
            slot.semantic_ambiguous,
            "cell {} carries the shared mark",
            slot.index
        );
        assert!(!slot.aliased, "cell {} names one function", slot.index);
        assert_eq!(slot.names, ["C_Sign"]);
    }
    plan.extend_exact(rebuilt)
        .unwrap_or_else(|error| panic!("the surviving provider must admit, not abort: {error}"));
    let kinds: Vec<RefusalKind> = plan
        .refused_modules_typed()
        .filter(|(object, _, _)| *object == PinnedObjectId(61))
        .map(|(_, _, kind)| kind)
        .collect();
    assert_eq!(kinds, [RefusalKind::CapacityWhole]);
    let module = plan
        .modules
        .iter()
        .find(|module| module.object == PinnedObjectId(60))
        .expect("the surviving provider stays admitted")
        .id;
    let survivors: Vec<_> = plan
        .slots
        .iter()
        .filter(|slot| slot.object == PinnedObjectId(60))
        .collect();
    assert_eq!(
        survivors.len(),
        60,
        "the surviving provider keeps its cells"
    );
    for slot in &survivors {
        assert_eq!(
            slot.module_ids,
            [module],
            "cell {} is sole-owned after the shed",
            slot.index
        );
        assert_eq!(
            plan.module_of_slot(slot.index),
            Some(module),
            "cell {} reads sole-owned, not ambiguous",
            slot.index
        );
        assert!(!slot.aliased, "cell {} names one function", slot.index);
        assert!(
            !slot.semantic_ambiguous,
            "cell {} sheds the removed sharing's mark",
            slot.index
        );
    }
    assert_eq!(
        plan.module_ambiguous, 0,
        "no surviving cell latches ambiguity"
    );
    assert_eq!(plan.active_slot_count(), 60);
    plan.validate_slot_index()
        .expect("the partial topology stays clean");
}

/// m-c companion: the shed keeps the ambiguity mark where the
/// ambiguity survives — on cells the shed leaves co-owned, and on
/// sole-owned cells whose names stay aliased. The companion shares
/// the provider's first 30 cells under the same name; the refused
/// forwarder shares all 60, rival-naming the last 30. The
/// forwarder carries the largest key, so it sheds first and alone.
#[test]
fn fallback_shed_keeps_ambiguity_on_shared_and_aliased_cells() {
    let filler = provider_with_tables(51, "/opt/filler.so", 1, 1952, true);
    let old = provider_with_tables(53, "/opt/old.so", 1, 60, true);
    let mut plan = scoped_plan(&[filler, old], AdmissionScope::Named);
    assert_eq!(plan.slots.len(), 2012, "100 lifetime slots free");
    let provider = provider_with_tables(60, "/opt/p.so", 1, 60, true);
    let mut companion = provider_with_tables(61, "/opt/g.so", 1, 30, true);
    let same: Vec<(&'static str, u32, u64)> =
        (0..30u64).map(|index| ("C_Sign", 60, index * 8)).collect();
    replace_table_targets(&mut companion, 0, &same);
    let mut forwarding = provider_with_tables(62, "/opt/f.so", 2, 50, true);
    let mut targets = same;
    targets.extend((30..60u64).map(|index| ("C_Verify", 60, index * 8)));
    replace_table_targets(&mut forwarding, 1, &targets);
    let rebuilt = scoped_plan(&[provider, companion, forwarding], AdmissionScope::Named);
    assert_eq!(rebuilt.slots.len(), 110, "the companion adds no new key");
    let first: Vec<_> = rebuilt
        .slots
        .iter()
        .filter(|slot| slot.object == PinnedObjectId(60) && slot.file_offset < 30 * 8)
        .collect();
    let second: Vec<_> = rebuilt
        .slots
        .iter()
        .filter(|slot| slot.object == PinnedObjectId(60) && slot.file_offset >= 30 * 8)
        .collect();
    assert_eq!(first.len(), 30);
    assert_eq!(second.len(), 30);
    for slot in &first {
        assert_eq!(
            slot.module_ids.len(),
            3,
            "cell {} is shared three ways",
            slot.index
        );
        assert!(slot.semantic_ambiguous);
        assert!(!slot.aliased);
        assert_eq!(slot.names, ["C_Sign"]);
    }
    for slot in &second {
        assert_eq!(
            slot.module_ids.len(),
            2,
            "cell {} is shared two ways",
            slot.index
        );
        assert!(slot.semantic_ambiguous);
        assert!(slot.aliased, "cell {} names two functions", slot.index);
        let mut names = slot.names.clone();
        names.sort();
        assert_eq!(names, ["C_Sign", "C_Verify"]);
    }
    plan.extend_exact(rebuilt)
        .unwrap_or_else(|error| panic!("the surviving providers must admit, not abort: {error}"));
    let kinds: Vec<RefusalKind> = plan
        .refused_modules_typed()
        .filter(|(object, _, _)| *object == PinnedObjectId(62))
        .map(|(_, _, kind)| kind)
        .collect();
    assert_eq!(
        kinds,
        [RefusalKind::CapacityWhole],
        "only the forwarder sheds"
    );
    assert!(
        plan.modules
            .iter()
            .any(|module| module.object == PinnedObjectId(61)),
        "the companion stays admitted"
    );
    let owner_of = |object: u32| {
        plan.modules
            .iter()
            .find(|module| module.object == PinnedObjectId(object))
            .unwrap_or_else(|| panic!("object {object} stays admitted"))
            .id
    };
    let provider_id = owner_of(60);
    let companion_id = owner_of(61);
    for slot in plan
        .slots
        .iter()
        .filter(|slot| slot.object == PinnedObjectId(60) && slot.file_offset < 30 * 8)
    {
        assert_eq!(
            slot.module_ids.iter().collect::<BTreeSet<_>>(),
            BTreeSet::from([&provider_id, &companion_id]),
            "cell {} stays co-owned",
            slot.index
        );
        assert_eq!(plan.module_of_slot(slot.index), None);
        assert!(
            slot.semantic_ambiguous,
            "cell {} keeps the surviving sharing's mark",
            slot.index
        );
    }
    for slot in plan
        .slots
        .iter()
        .filter(|slot| slot.object == PinnedObjectId(60) && slot.file_offset >= 30 * 8)
    {
        assert_eq!(
            slot.module_ids,
            [provider_id],
            "cell {} is sole-owned after the shed",
            slot.index
        );
        assert_eq!(plan.module_of_slot(slot.index), Some(provider_id));
        assert!(slot.aliased, "cell {} names stay merged", slot.index);
        assert!(
            slot.semantic_ambiguous,
            "cell {} keeps the surviving names' mark",
            slot.index
        );
    }
    assert_eq!(
        plan.module_ambiguous, 30,
        "the co-owned half latches ambiguity"
    );
    assert_eq!(plan.active_slot_count(), 60);
    plan.validate_slot_index()
        .expect("the partial topology stays clean");
}

/// Re-admit cost fixture (tier-3 review of port3 fix1): twenty small
/// new providers past 100 free slots — the fallback refuses nineteen
/// whole and admits the first, and every refused victim gets one
/// trial back, each re-running the shed from the pristine snapshot.
/// The trial count is victim-bounded and every trial re-validates, so
/// the pass costs V trials x V shed steps with one reuse assignment
/// each; this fixture's suite time is the cost proof. It prints its
/// extend time under `--nocapture` for the record.
#[test]
fn fallback_with_many_whole_refused_victims_admits_only_what_fits() {
    let filler = provider_with_tables(51, "/opt/filler.so", 1, 1952, true);
    let old = provider_with_tables(53, "/opt/old.so", 1, 60, true);
    let mut plan = scoped_plan(&[filler, old], AdmissionScope::Named);
    assert_eq!(plan.slots.len(), 2012, "100 lifetime slots free");
    let providers: Vec<ReconciledModule> = (0..20u32)
        .map(|index| {
            provider_with_tables(
                60 + index,
                &format!("/opt/victim{index:02}.so"),
                1,
                60,
                true,
            )
        })
        .collect();
    // Fresh snapshot: 1,200 slots fit on their own; the extension
    // overflows by 1,100 past the lifetime prior.
    let rebuilt = scoped_plan(&providers, AdmissionScope::Named);
    assert_eq!(rebuilt.slots.len(), 1200);
    let start = std::time::Instant::now();
    plan.extend_exact(rebuilt)
        .unwrap_or_else(|error| panic!("one fitting provider must admit, not abort: {error}"));
    eprintln!(
        "re-admit fixture: 19 refused victims re-tried in {:?}",
        start.elapsed()
    );
    assert_eq!(
        slots_of(&plan, 60),
        60,
        "the first-admitted provider fits and stays"
    );
    for index in 1..20u32 {
        assert_eq!(
            slots_of(&plan, 60 + index),
            0,
            "victim {index} stays refused"
        );
        let kinds: Vec<RefusalKind> = plan
            .refused_modules_typed()
            .filter(|(object, _, _)| *object == PinnedObjectId(60 + index))
            .map(|(_, _, kind)| kind)
            .collect();
        assert_eq!(kinds, [RefusalKind::CapacityWhole], "victim {index}");
    }
    assert_eq!(plan.modules_skipped.len(), 19);
    assert_eq!(plan.active_slot_count(), 60);
    plan.validate_slot_index()
        .expect("the partial topology stays clean");
}

/// I-C (tier-3 review of port3 fix1): a count-only return reoccupies
/// another pin's retired semantic cells of the same file. The
/// cross-pin forward flip is lossless — extend keeps the old
/// authorized names, stays count-only and attaches a new link — so
/// with room it tickets and reoccupies instead of burning fresh
/// cells. Exact names and a positive file identity match on both
/// sides, like every cross-pin reclaim.
#[test]
fn cross_pin_count_only_return_reoccupies_a_retired_semantic_cell_with_room() {
    let identity = test_identity(7, "sha-xpin-forward");
    let worker = |pin: u32| {
        let mut module = sole_complete_module();
        module.object = PinnedObjectId(pin);
        module.scanned.key = scanned_key(PinnedObjectId(pin));
        for entry in &mut module.scanned.tables[0].entries {
            entry.object = scanned_key(PinnedObjectId(pin));
        }
        module.entry_objects = vec![vec![PinnedObjectId(pin); 68]];
        module.forward_verified = vec![vec![false; 68]];
        module
    };
    let mut plan = scoped_plan(&[], AdmissionScope::Named);
    // Pin 100 arrives semantic and retires.
    let identities = BTreeMap::from([(PinnedObjectId(100), identity.clone())]);
    let rebuilt = plan.rebuild_from_sources_with_identities(
        std::slice::from_ref(&worker(100)),
        &[],
        &identities,
    );
    assert!(rebuilt.reclaimed.is_empty(), "the first pin is fresh");
    plan.extend_exact(rebuilt)
        .unwrap_or_else(|error| panic!("pin 100 arrival must not refuse: {error}"));
    assert_eq!(plan.slots.len(), 68);
    assert!(
        plan.slots.iter().all(|slot| slot.semantic_authorized),
        "pin 100 attaches semantic"
    );
    let rebuilt = plan.rebuild_from_sources(&[], &[], &PinnedObjects::empty());
    plan.extend_exact(rebuilt)
        .unwrap_or_else(|error| panic!("pin 100 exit must not refuse: {error}"));
    assert_eq!(plan.retired_slots.len(), 68, "pin 100");
    plan.revivable.clone_from(&plan.retired_keys);
    // A new pin of the same file returns count-only: 68 tickets, and
    // the return reoccupies the retired semantic cells in place.
    let returning = count_only_copy(&worker(101), false);
    let identities = BTreeMap::from([(PinnedObjectId(101), identity.clone())]);
    let rebuilt = plan.rebuild_from_sources_with_identities(
        std::slice::from_ref(&returning),
        &[],
        &identities,
    );
    assert_eq!(
        rebuilt.reclaimed.len(),
        68,
        "merge tickets the cross-pin forward flip"
    );
    let delta = plan
        .extend_exact(rebuilt)
        .unwrap_or_else(|error| panic!("the forward flip must not refuse: {error}"));
    assert_eq!(delta.new.len(), 68);
    assert!(
        delta.new.iter().all(|slot| (slot.index as usize) < 68),
        "the return reoccupies, never fresh: {:?}",
        delta.new.iter().map(|slot| slot.index).collect::<Vec<_>>()
    );
    assert!(
        delta
            .new
            .iter()
            .all(|slot| slot.descriptor_index == 0 && !slot.semantic_authorized),
        "the flip attaches count-only"
    );
    assert_eq!(plan.slots.len(), 68, "no fresh cell burns");
    assert!(plan.retired_slots.is_empty());
    assert!(
        plan.modules_skipped.is_empty(),
        "no refusal: {:?}",
        plan.modules_skipped
    );
    let module = plan
        .modules
        .iter()
        .find(|module| module.object == PinnedObjectId(101))
        .expect("the returning pin stays admitted")
        .id;
    for slot in &plan.slots {
        assert_eq!(slot.names.len(), 1, "cell {} keeps one name", slot.index);
        assert_ne!(
            slot.names[0], UNKNOWN_FUNCTION_NAME,
            "cell {} keeps its authorized name",
            slot.index
        );
        assert_eq!(
            plan.module_of_slot(slot.index),
            Some(module),
            "cell {} stays sole-owned",
            slot.index
        );
    }
    assert_eq!(plan.module_ambiguous, 0);
    plan.validate_slot_index()
        .expect("the partial topology stays clean");
}

/// M-1 (tier-3 review of port3 fix1): a reclaimed cell that merges
/// ambiguous is marked semantic-ambiguous even when it reoccupies
/// count-only. The kept path marks such cells; the reclaim path
/// forced count-only before the ambiguity check ran, so the mark
/// never landed.
#[test]
fn ambiguous_count_only_reclaim_marks_semantic_ambiguity() {
    let filler = provider_with_tables(51, "/opt/filler.so", 1, MAX_SLOTS as usize - 68, true);
    let mut plan = scoped_plan(
        &[
            filler.clone(),
            count_only_copy(&sole_complete_module(), false),
        ],
        AdmissionScope::Shared,
    );
    assert_eq!(plan.slots.len(), MAX_SLOTS as usize);
    plan.object_identities
        .insert(PinnedObjectId(42), test_identity(42, "sha-amb-count-only"));
    let rebuilt =
        plan.rebuild_from_sources(std::slice::from_ref(&filler), &[], &PinnedObjects::empty());
    plan.extend_exact(rebuilt).unwrap();
    plan.revivable.clone_from(&plan.retired_keys);
    let mut returning = count_only_copy(&sole_complete_module(), false);
    returning.object = PinnedObjectId(90);
    returning.entry_objects = vec![vec![PinnedObjectId(90); 68]];
    let identities =
        BTreeMap::from([(PinnedObjectId(90), test_identity(42, "sha-amb-count-only"))]);
    let mut rebuilt =
        plan.rebuild_from_sources_with_identities(&[filler, returning], &[], &identities);
    assert_eq!(rebuilt.reclaimed.len(), 68);
    // Module 0 is the filler; the returning module gets a rival id,
    // like the semantic twin: the merge would otherwise donate the
    // historical id and no ambiguity would arise.
    let returning_id = ModuleId(2);
    let returning_object = PinnedObjectId(90);
    for module in &mut rebuilt.modules {
        if module.object == returning_object {
            module.id = returning_id;
        }
    }
    for slot in &mut rebuilt.slots {
        if slot.object == returning_object {
            slot.module_ids = vec![returning_id];
        }
    }
    let delta = plan.extend_exact_with_stable_module_ids(rebuilt).unwrap();
    assert_eq!(delta.new.len(), 68);
    assert!(
        delta
            .new
            .iter()
            .all(|slot| slot.descriptor_index == 0 && !slot.semantic_authorized),
        "the reclaim reoccupies count-only"
    );
    assert_eq!(
        plan.module_ambiguous, 68,
        "the rival owner latches ambiguity"
    );
    for slot in &delta.new {
        assert!(
            slot.semantic_ambiguous,
            "a newly ambiguous reclaim is marked: {slot:?}"
        );
    }
    plan.validate_slot_index()
        .expect("the partial topology stays clean");
}

/// A failed replacement forgets only its own retired position: the
/// key's other-shape generation elsewhere stays revivable.
#[test]
fn forget_retired_key_keeps_the_key_s_other_generation() {
    let (descriptor, ambiguous) = crate::kinds::descriptor_index(&["C_Sign".to_string()]);
    assert!(
        !ambiguous && descriptor != 0,
        "the twin needs a semantic descriptor"
    );
    let slot = |index: u32, semantic: bool| Slot {
        index,
        descriptor_index: if semantic { descriptor } else { 0 },
        object: PinnedObjectId(43),
        object_path: "/opt/forget.so".into(),
        file_offset: u64::from(index) * 8,
        names: vec!["C_Sign".into()],
        aliased: false,
        semantics: crate::kinds::DESCRIPTORS[if semantic { descriptor } else { 0 } as usize],
        semantic_authorized: semantic,
        semantic_ambiguous: false,
        fork_safe: false,
        module_ids: vec![ModuleId(0)],
    };
    let mut plan = AttachPlan::from_slots(vec![slot(0, true), slot(1, false)]);
    plan.deactivate(0);
    plan.deactivate(1);
    let key0 = AttachKey::of(&plan.slots[0]);
    let key1 = AttachKey::of(&plan.slots[1]);
    // The two-generation shape a flip-flopping key holds: semantic
    // at 0, count-only at 1.
    let mut both = RetiredPositions::at(true, 0);
    both.set(false, 1);
    plan.retired_keys.insert(key0, both);
    plan.revivable.insert(key0, both);
    plan.retired_keys.remove(&key1);
    plan.forget_retired_key(0);
    assert_eq!(
        plan.retired_keys.get(&key0),
        Some(&RetiredPositions::at(false, 1)),
        "forgetting one position keeps the other generation"
    );
    assert_eq!(
        plan.revivable.get(&key0),
        Some(&RetiredPositions::at(false, 1)),
        "revivable keeps the other generation too"
    );
}

/// I-C at capacity (tier-3 review of port3 fix1): with the lifetime
/// budget full, a new pin's count-only return reoccupies its file's
/// retired semantic cells instead of refusing the module whole.
#[test]
fn cross_pin_count_only_return_reoccupies_at_capacity_instead_of_refusing() {
    let identity = test_identity(7, "sha-xpin-forward-full");
    let worker = |pin: u32| {
        let mut module = sole_complete_module();
        module.object = PinnedObjectId(pin);
        module.scanned.key = scanned_key(PinnedObjectId(pin));
        for entry in &mut module.scanned.tables[0].entries {
            entry.object = scanned_key(PinnedObjectId(pin));
        }
        module.entry_objects = vec![vec![PinnedObjectId(pin); 68]];
        module.forward_verified = vec![vec![false; 68]];
        module
    };
    let filler = provider_with_tables(51, "/opt/filler.so", 1, MAX_SLOTS as usize - 68, true);
    let mut plan = scoped_plan(&[filler.clone(), worker(100)], AdmissionScope::Shared);
    assert_eq!(plan.slots.len(), MAX_SLOTS as usize);
    plan.object_identities
        .insert(PinnedObjectId(100), identity.clone());
    let rebuilt =
        plan.rebuild_from_sources(std::slice::from_ref(&filler), &[], &PinnedObjects::empty());
    plan.extend_exact(rebuilt).unwrap();
    assert_eq!(plan.retired_slots.len(), 68);
    plan.revivable.clone_from(&plan.retired_keys);
    let returning = count_only_copy(&worker(101), false);
    let identities = BTreeMap::from([(PinnedObjectId(101), identity.clone())]);
    let rebuilt = plan.rebuild_from_sources_with_identities(&[filler, returning], &[], &identities);
    assert_eq!(
        rebuilt.reclaimed.len(),
        68,
        "merge tickets the cross-pin forward flip"
    );
    assert!(
        rebuilt.modules_skipped.is_empty(),
        "the ticketed return is admitted: {:?}",
        rebuilt.modules_skipped
    );
    plan.extend_exact(rebuilt)
        .unwrap_or_else(|error| panic!("the at-capacity flip must not refuse: {error}"));
    assert_eq!(plan.slots.len(), MAX_SLOTS as usize);
    assert!(plan.retired_slots.is_empty());
    assert!(
        plan.modules_skipped.is_empty(),
        "no refusal and no lowering: {:?}",
        plan.modules_skipped
    );
    assert_eq!(
        plan.slots
            .iter()
            .filter(|slot| slot.object == PinnedObjectId(101))
            .filter(|slot| slot.descriptor_index == 0 && !slot.semantic_authorized)
            .count(),
        68,
        "the return reoccupies count-only"
    );
    assert_eq!(plan.module_ambiguous, 0);
    plan.validate_slot_index()
        .expect("the partial topology stays clean");
}

/// Extension fallback, refusal quality: the fallback refusal of a
/// heuristic provider at capacity uses the shared capacity reason —
/// reserve clause, counter hint, counted demand — and drops the
/// module's own skips, surfaces and ordinals with its slots, like a
/// merge-time refusal. Survivors keep theirs.
#[test]
fn fallback_refusal_names_hints_and_drops_module_evidence() {
    use crate::discovery::scan::Skipped;

    let filler = provider_with_tables(51, "/opt/filler.so", 1, 1400, true);
    let retired = provider_with_tables(53, "/opt/retired.so", 1, 650, true);
    let mut plan =
        scoped_plan_with_counter_hint(&[filler.clone(), retired], AdmissionScope::Shared);
    assert_eq!(plan.slots.len(), 2050);
    let rebuilt =
        plan.rebuild_from_sources(std::slice::from_ref(&filler), &[], &PinnedObjects::empty());
    plan.extend_exact(rebuilt).unwrap();
    assert_eq!(plan.retired_slots.len(), 650);
    let mut a = provider_with_tables(60, "/opt/a.so", 1, 60, false);
    a.scanned.tables[0].unpinned = vec![Skipped {
        subject: "C_A".into(),
        reason: "holder-a exited".into(),
    }];
    let mut b = provider_with_tables(61, "/opt/b.so", 1, 60, false);
    b.scanned.tables[0].unpinned = vec![Skipped {
        subject: "C_B".into(),
        reason: "holder-b exited".into(),
    }];
    // Fresh snapshot with the counter hint: 1,520 slots fit on their
    // own; only the lifetime prior makes the extension overflow.
    let rebuilt = scoped_plan_with_counter_hint(&[filler, a, b], AdmissionScope::Shared);
    assert_eq!(rebuilt.slots.len(), 1520);
    plan.extend_exact(rebuilt)
        .unwrap_or_else(|error| panic!("one fitting provider must admit, not abort: {error}"));
    assert_eq!(slots_of(&plan, 60), 60, "the survivor keeps its cells");
    assert_eq!(slots_of(&plan, 61), 0, "the refused module owns no cell");
    let refused = refusal_of(&plan, "/opt/b.so").expect("B is a counted refusal");
    assert!(
        refused
            .reason
            .contains("reserved for providers with a corroborated function table"),
        "the refusal names the reserve: {}",
        refused.reason
    );
    assert!(
        refused.reason.contains("--counter-mode counts"),
        "the refusal names the counter remedy: {}",
        refused.reason
    );
    assert_eq!(
        whole_refusal_needed_count(&refused.reason),
        Some(60),
        "the refusal counts its demand: {}",
        refused.reason
    );
    // Tier-3 review of port3: refusal holders count kept and reused
    // cells only — the surviving provider's 60 fresh cells hold no
    // room yet, so the holder clause names the 1,400 kept filler
    // cells and nothing else.
    assert!(
        refused.reason.contains("held by /opt/filler.so 1400"),
        "the refusal names what holds the room: {}",
        refused.reason
    );
    assert!(
        !refused.reason.contains("/opt/a.so"),
        "holders count kept cells only, never fresh demand: {}",
        refused.reason
    );
    assert_eq!(plan.modules_skipped.len(), 1);
    assert!(
        plan.skipped
            .iter()
            .any(|skip| skip.reason == "holder-a exited"),
        "the survivor keeps its skips: {:?}",
        plan.skipped
    );
    assert!(
        !plan
            .skipped
            .iter()
            .any(|skip| skip.reason == "holder-b exited"),
        "the refused module drops its skips: {:?}",
        plan.skipped
    );
    assert!(
        plan.surfaces
            .iter()
            .any(|surface| surface.source.starts_with("/opt/a.so table ")),
        "the survivor keeps its surfaces: {:?}",
        plan.surfaces
    );
    assert!(
        !plan
            .surfaces
            .iter()
            .any(|surface| surface.source.starts_with("/opt/b.so table ")),
        "the refused module drops its surfaces: {:?}",
        plan.surfaces
    );
    assert!(
        plan.slot_ordinals
            .keys()
            .any(|key| key.object == PinnedObjectId(60)),
        "the survivor keeps its ordinals"
    );
    assert!(
        !plan
            .slot_ordinals
            .keys()
            .any(|key| key.object == PinnedObjectId(61)),
        "the refused module drops its ordinals"
    );
    plan.validate_slot_index()
        .expect("the partial topology stays clean");
}

/// Extension fallback, visibility: when the fallback fires, its gap
/// record says so and names what merge charged against what the
/// extension needs, so a merge/extend disagreement reads as a
/// diagnosed fallback instead of an ordinary whole refusal.
#[test]
fn extension_fallback_marks_its_gaps_with_merge_and_extend_charges() {
    let filler = provider_with_tables(51, "/opt/filler.so", 1, 1952, true);
    let old = provider_with_tables(53, "/opt/old.so", 1, 60, true);
    let mut plan = scoped_plan(&[filler.clone(), old], AdmissionScope::Named);
    let rebuilt =
        plan.rebuild_from_sources(std::slice::from_ref(&filler), &[], &PinnedObjects::empty());
    plan.extend_exact(rebuilt).unwrap();
    let a = provider_with_tables(60, "/opt/a.so", 1, 60, true);
    let b = provider_with_tables(61, "/opt/b.so", 1, 60, true);
    // Fresh snapshot: 2,072 slots fit on their own; only the lifetime
    // prior makes the extension overflow by the second provider.
    let rebuilt = scoped_plan(&[filler, a, b], AdmissionScope::Named);
    plan.extend_exact(rebuilt)
        .unwrap_or_else(|error| panic!("one fitting provider must admit, not abort: {error}"));
    let refused = refusal_of(&plan, "/opt/b.so").expect("B is a counted refusal");
    assert!(
        refused.reason.contains("extend fallback fired"),
        "the gap says the fallback fired: {}",
        refused.reason
    );
    assert!(
        refused
            .reason
            .contains("merge charged 120 additions in a 2072-slot snapshot"),
        "the gap names the merge charge: {}",
        refused.reason
    );
    assert!(
        refused
            .reason
            .contains("extend needs 120 additions in 2132 of 2112 lifetime slots"),
        "the gap names the extend need: {}",
        refused.reason
    );
}

/// Property-style matrix over the reclaim disagreements that used to
/// surface at capacity: retired shape (heuristic count-only or semantic),
/// returning shape (heuristic same-key or semantic cross-ID), a second
/// claimant (none, the same targets, or a corroborated provider with its
/// own fresh demand), a rival stable module id, and room (none or one
/// standard table). For every case, merge's charge and the extension's
/// allocation must agree: `extend_exact_with_stable_module_ids` is Ok, no
/// slot is lost, and no linked descriptor is lowered without a replace or
/// a new attach.
#[test]
fn merge_charge_and_extension_agree_across_reclaim_scenarios() {
    let heuristic = |object: u32, path: &'static str| {
        let mut module = provider_with_tables(object, path, 1, 68, false);
        let targets: Vec<(&'static str, u32, u64)> = (0..68u64)
            .map(|index| ("C_Sign", object, 0x1000 + index * 8))
            .collect();
        replace_table_targets(&mut module, 0, &targets);
        module
    };
    for semantic in [false, true] {
        for co_claim in ["none", "same", "own"] {
            for rival_module in [false, true] {
                for room in [0usize, 68] {
                    let filler = provider_with_tables(
                        51,
                        "/opt/filler.so",
                        1,
                        MAX_SLOTS as usize - 68 - room,
                        true,
                    );
                    // One 68-target generation retires.
                    let mut plan = if semantic {
                        scoped_plan(
                            &[filler.clone(), sole_complete_module()],
                            AdmissionScope::Shared,
                        )
                    } else {
                        let mut retired = provider_with_tables(42, "/opt/obj69.so", 1, 68, false);
                        let targets: Vec<(&'static str, u32, u64)> = (0..68u64)
                            .map(|index| ("C_Sign", 69, 0x1000 + index * 8))
                            .collect();
                        replace_table_targets(&mut retired, 0, &targets);
                        scoped_plan(&[filler.clone(), retired], AdmissionScope::Named)
                    };
                    plan.object_identities
                        .insert(PinnedObjectId(42), test_identity(42, "sha-matrix"));
                    let rebuilt = plan.rebuild_from_sources(
                        std::slice::from_ref(&filler),
                        &[],
                        &PinnedObjects::empty(),
                    );
                    plan.extend_exact(rebuilt).unwrap();
                    plan.revivable.clone_from(&plan.retired_keys);
                    let (returning_object, returning) = if semantic {
                        let mut returning = sole_complete_module();
                        returning.object = PinnedObjectId(90);
                        returning.entry_objects = vec![vec![PinnedObjectId(90); 68]];
                        (90, returning)
                    } else {
                        (69, heuristic(69, "/opt/obj69.so"))
                    };
                    let mut modules = vec![filler.clone(), returning.clone()];
                    match co_claim {
                        "same" => {
                            let target_object = if semantic { 90 } else { 69 };
                            let mut forward =
                                provider_with_tables(91, "/opt/forward.so", 1, 68, false);
                            let targets: Vec<(&'static str, u32, u64)> = (0..68u64)
                                .map(|index| ("C_Sign", target_object, 0x1000 + index * 8))
                                .collect();
                            replace_table_targets(&mut forward, 0, &targets);
                            modules.push(forward);
                        }
                        // Corroborated: a heuristic co-claimant is
                        // refused by the Shared reserve at this budget,
                        // so its fresh demand could never race a rival
                        // reclaim for the free room.
                        "own" => {
                            modules.push(provider_with_tables(91, "/opt/forward.so", 1, 68, true))
                        }
                        _ => {}
                    }
                    let identities = if semantic {
                        BTreeMap::from([(
                            PinnedObjectId(returning_object),
                            test_identity(42, "sha-matrix"),
                        )])
                    } else {
                        BTreeMap::new()
                    };
                    let mut rebuilt =
                        plan.rebuild_from_sources_with_identities(&modules, &[], &identities);
                    if rival_module {
                        let returning_id = ModuleId(
                            rebuilt
                                .modules
                                .iter()
                                .chain(plan.modules.iter())
                                .map(|module| module.id.0)
                                .max()
                                .unwrap_or(0)
                                + 1,
                        );
                        for module in &mut rebuilt.modules {
                            if module.object == PinnedObjectId(returning_object) {
                                module.id = returning_id;
                            }
                        }
                        for slot in &mut rebuilt.slots {
                            if slot.object == PinnedObjectId(returning_object) {
                                slot.module_ids = vec![returning_id];
                            }
                        }
                    }
                    let before: Vec<u32> = plan
                        .slots
                        .iter()
                        .map(|slot| slot.descriptor_index)
                        .collect();
                    let skipped_before = rebuilt.modules_skipped.clone();
                    let refused_before = rebuilt.refused_module_objects.clone();
                    let delta = plan.extend_exact_with_stable_module_ids(rebuilt).unwrap_or_else(
                            |error| {
                                panic!(
                                    "semantic {semantic}, co_claim {co_claim}, rival {rival_module}, room {room}: {error}"
                                )
                            },
                        );
                    plan.validate_slot_index()
                        .expect("rebuilt topology is clean");
                    assert!(
                        plan.slots.len() <= MAX_SLOTS as usize,
                        "semantic {semantic}, co_claim {co_claim}: capacity grew"
                    );
                    assert_eq!(
                        plan.modules_skipped, skipped_before,
                        "semantic {semantic}, co_claim {co_claim}, rival {rival_module}, room {room}: \
                             extend adds no refusal"
                    );
                    assert_eq!(
                        plan.refused_module_objects, refused_before,
                        "semantic {semantic}, co_claim {co_claim}, rival {rival_module}, room {room}: \
                             extend adds no typed refusal"
                    );
                    for (index, old) in before.iter().enumerate() {
                        if *old != 0 && plan.slots[index].descriptor_index == 0 {
                            assert!(
                                delta
                                    .replace
                                    .iter()
                                    .chain(&delta.new)
                                    .any(|slot| slot.index as usize == index),
                                "semantic {semantic}, co_claim {co_claim}, rival {rival_module}, room {room}: \
                                     slot {index} was lowered without a replace or fresh attach"
                            );
                        }
                    }
                }
            }
        }
    }
}

/// Property-style audit of the merge/selection/extension seam over small
/// pseudo-random scenarios (fixed seed): retired count-only or semantic
/// cells, an identity-matching or failing returning pin, an optional
/// same-file co-claimant, an optional rival stable module id, a full or
/// partly free budget, and a random ordered subset of selection tables
/// renaming ticketed, returning, kept or fresh keys. Every admission and
/// every counted refusal must still leave an extension that allocates
/// exactly what validation charged: `extend_exact_with_stable_module_ids`
/// is Ok, capacity never grows, refused tables leave the reclaim tickets
/// intact, and no linked descriptor is lowered without a replace or a
/// new attach.
#[test]
fn selection_tables_and_reclaims_never_leave_uncharged_additions() {
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = |bound: usize| {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        ((state >> 33) as usize) % bound
    };
    let names: Vec<&'static str> = pkcs11_module::FUNCTION_LIST_FIELDS
        .iter()
        .map(|field| field.name)
        .collect();
    for scenario in 0..32 {
        let semantic = next(2) == 1;
        let room = if next(2) == 1 { 68 } else { 0 };
        let count = if semantic {
            68
        } else {
            [1usize, 4, 68][next(3)]
        };
        let identity_ok = next(2) == 1;
        let rival = next(2) == 1;
        let co_claim = next(2) == 1;
        let label = format!(
            "scenario {scenario} (semantic {semantic}, room {room}, count {count}, \
                 identity {identity_ok}, rival {rival}, co_claim {co_claim})"
        );

        let filler = provider_with_tables(
            51,
            "/opt/filler.so",
            1,
            MAX_SLOTS as usize - count - room,
            true,
        );
        let old = if semantic {
            sole_complete_module()
        } else {
            let mut old = provider_with_tables(42, "/opt/retired.so", 1, count, false);
            let targets: Vec<(&'static str, u32, u64)> = (0..count as u64)
                .map(|index| ("C_Sign", 42, 0x1000 + index * 8))
                .collect();
            replace_table_targets(&mut old, 0, &targets);
            old
        };
        let mut plan = scoped_plan(&[filler.clone(), old], AdmissionScope::Named);
        assert_eq!(
            plan.slots.len(),
            MAX_SLOTS as usize - room,
            "{label}: the plan fills all but the chosen room"
        );
        plan.object_identities
            .insert(PinnedObjectId(42), test_identity(42, "sha-audit"));
        let rebuilt =
            plan.rebuild_from_sources(std::slice::from_ref(&filler), &[], &PinnedObjects::empty());
        plan.extend_exact(rebuilt).unwrap();
        assert_eq!(plan.retired_slots.len(), count, "{label}: retired");
        plan.revivable.clone_from(&plan.retired_keys);

        let returning = if semantic {
            let mut returning = sole_complete_module();
            returning.object = PinnedObjectId(90);
            returning.entry_objects = vec![vec![PinnedObjectId(90); 68]];
            returning
        } else {
            let mut returning = provider_with_tables(42, "/opt/retired.so", 1, count, false);
            returning.object = PinnedObjectId(90);
            returning.entry_objects = vec![vec![PinnedObjectId(90); count]];
            let targets: Vec<(&'static str, u32, u64)> = (0..count as u64)
                .map(|index| ("C_Sign", 90, 0x1000 + index * 8))
                .collect();
            replace_table_targets(&mut returning, 0, &targets);
            returning
        };
        let mut modules = vec![filler, returning];
        if co_claim {
            let mut forward = provider_with_tables(91, "/opt/forward.so", 1, count, false);
            let targets: Vec<(&'static str, u32, u64)> = if semantic {
                names
                    .iter()
                    .enumerate()
                    .map(|(index, name)| (*name, 90, 0x1000 + index as u64 * 8))
                    .collect()
            } else {
                (0..count as u64)
                    .map(|index| ("C_Sign", 90, 0x1000 + index * 8))
                    .collect()
            };
            replace_table_targets(&mut forward, 0, &targets);
            let path = if semantic {
                "/opt/p11.so"
            } else {
                "/opt/retired.so"
            };
            for entry in &mut forward.scanned.tables[0].entries {
                entry.object_path = path.into();
            }
            modules.push(forward);
        }
        let identities = if identity_ok {
            BTreeMap::from([(PinnedObjectId(90), test_identity(42, "sha-audit"))])
        } else {
            BTreeMap::new()
        };
        let mut rebuilt = plan.rebuild_from_sources_with_identities(&modules, &[], &identities);
        if rival {
            let returning_id = ModuleId(
                rebuilt
                    .modules
                    .iter()
                    .chain(plan.modules.iter())
                    .map(|module| module.id.0)
                    .max()
                    .unwrap_or(0)
                    + 1,
            );
            for module in &mut rebuilt.modules {
                if module.object == PinnedObjectId(90) {
                    module.id = returning_id;
                }
            }
            for slot in &mut rebuilt.slots {
                if slot.object == PinnedObjectId(90) {
                    slot.module_ids = vec![returning_id];
                }
            }
        }

        let module_for = |object: PinnedObjectId| {
            rebuilt
                .modules
                .iter()
                .find(|module| module.object == object)
                .map(|module| module.id)
        };
        let returning_module = module_for(PinnedObjectId(90));
        let filler_module = module_for(PinnedObjectId(51));
        let ticketed: Vec<AttachKey> = rebuilt.reclaimed.keys().copied().collect();
        let returning_keys: Vec<AttachKey> = rebuilt
            .slots
            .iter()
            .filter(|slot| slot.object == PinnedObjectId(90) && rebuilt.is_active(slot.index))
            .map(AttachKey::of)
            .collect();
        let mut candidates: Vec<(ModuleId, Vec<SelectionTableTarget>)> = Vec::new();
        if let (Some(module), Some(key)) = (returning_module, ticketed.first()) {
            candidates.push((
                module,
                vec![selection_target(
                    key.object,
                    key.file_offset,
                    "C_VerifyUpdate",
                )],
            ));
        }
        if let (Some(module), Some(key)) = (
            returning_module,
            ticketed.get(1).or_else(|| returning_keys.first()),
        ) {
            candidates.push((
                module,
                vec![selection_target(key.object, key.file_offset, "C_Encrypt")],
            ));
        }
        if let Some(module) = returning_module {
            let offset = 0x8000 + count as u64 * 8;
            candidates.push((
                module,
                vec![selection_target(PinnedObjectId(90), offset, "C_Digest")],
            ));
        }
        if let (Some(module), Some(slot)) = (
            filler_module,
            rebuilt
                .slots
                .iter()
                .find(|slot| slot.object == PinnedObjectId(51)),
        ) {
            let offset = slot.file_offset;
            candidates.push((
                module,
                vec![selection_target(PinnedObjectId(51), offset, "C_DigestKey")],
            ));
        }
        if let (Some(module), Some(key)) = (returning_module, returning_keys.first()) {
            candidates.push((
                module,
                vec![
                    selection_target(key.object, key.file_offset, "C_Decrypt"),
                    selection_target(key.object, key.file_offset, "C_Digest"),
                ],
            ));
        }
        let mut operations: Vec<(ModuleId, Vec<SelectionTableTarget>)> =
            candidates.into_iter().filter(|_| next(2) == 0).collect();
        for index in (1..operations.len()).rev() {
            operations.swap(index, next(index + 1));
        }
        for (module, targets) in operations {
            let tickets = rebuilt.reclaimed.clone();
            let touched: Vec<AttachKey> = targets
                .iter()
                .map(|target| AttachKey {
                    object: target.object,
                    file_offset: target.file_offset,
                })
                .collect();
            match rebuilt.add_selection_table(&plan, module, targets) {
                Ok(()) => {
                    for key in touched {
                        if tickets.contains_key(&key) {
                            assert!(
                                !rebuilt.reclaimed.contains_key(&key),
                                "{label}: an admitted rename drops its reclaim ticket"
                            );
                        }
                    }
                }
                Err(_) => assert_eq!(
                    rebuilt.reclaimed, tickets,
                    "{label}: a refused selection table leaves the tickets intact"
                ),
            }
        }

        let before: Vec<u32> = plan
            .slots
            .iter()
            .map(|slot| slot.descriptor_index)
            .collect();
        let skipped_before = rebuilt.modules_skipped.clone();
        let refused_before = rebuilt.refused_module_objects.clone();
        let delta = plan
            .extend_exact_with_stable_module_ids(rebuilt)
            .unwrap_or_else(|error| {
                panic!("{label}: a refusal must never leave an uncharged addition: {error}")
            });
        plan.validate_slot_index()
            .unwrap_or_else(|error| panic!("{label}: {error}"));
        assert!(
            plan.slots.len() <= MAX_SLOTS as usize,
            "{label}: capacity grew"
        );
        assert_eq!(
            plan.modules_skipped, skipped_before,
            "{label}: extend adds no refusal"
        );
        assert_eq!(
            plan.refused_module_objects, refused_before,
            "{label}: extend adds no typed refusal"
        );
        for (index, old) in before.iter().enumerate() {
            if *old != 0 && plan.slots[index].descriptor_index == 0 {
                assert!(
                    delta
                        .replace
                        .iter()
                        .chain(&delta.new)
                        .any(|slot| slot.index as usize == index),
                    "{label}: slot {index} was lowered without a replace or fresh attach"
                );
            }
        }
    }
}

/// Partial function-level admission keeps reclaimable targets: when a
/// corroborated provider fits neither whole nor as a table prefix, its
/// count-only/lifecycle reclaimable endpoints ride free and the fresh
/// ones are the only partial gap. Dropping them from the fallback would
/// refuse the provider whole with no record of what could have attached.
#[test]
fn partial_reclaim_fallback_keeps_reclaimable_targets() {
    let fill = provider_with_tables(201, "/opt/fill.so", 1, MAX_SLOTS as usize - 68, true);
    let mut old = provider_with_tables(82, "/opt/libsofthsm2.so", 1, 68, true);
    let mut old_targets: Vec<(&'static str, u32, u64)> = (0..60)
        .map(|index| ("C_Initialize", 82, index * 8))
        .collect();
    old_targets.extend((0..8).map(|index| ("C_Sign", 82, 480 + index * 8)));
    replace_table_targets(&mut old, 0, &old_targets);
    let plan = build_from_sources_for_policy_scoped(
        &[fill, old],
        &[],
        &PinnedObjects::empty(),
        AdmissionPolicy::detailed(),
        AdmissionScope::Shared,
    );
    assert_eq!(plan.slots.len(), MAX_SLOTS as usize, "budget is full");
    let mut plan = plan;
    plan.object_identities
        .insert(PinnedObjectId(82), test_identity(82, "sha-partial"));
    let rebuilt = plan.rebuild_from_sources(&[], &[], &PinnedObjects::empty());
    plan.extend_exact(rebuilt).unwrap();
    plan.revivable.clone_from(&plan.retired_keys);
    let mut returning = provider_with_tables(82, "/opt/libsofthsm2.so", 1, 68, true);
    returning.object = PinnedObjectId(90);
    let mut targets: Vec<(&'static str, u32, u64)> = (0..60)
        .map(|index| ("C_Initialize", 90, index * 8))
        .collect();
    targets.extend((0..8).map(|index| ("C_Sign", 90, 0x10000 + index * 8)));
    replace_table_targets(&mut returning, 0, &targets);
    let identities = BTreeMap::from([(PinnedObjectId(90), test_identity(82, "sha-partial"))]);
    let rebuilt = plan.rebuild_from_sources_with_identities(
        std::slice::from_ref(&returning),
        &[],
        &identities,
    );
    assert_eq!(rebuilt.reclaimed.len(), 60, "lifecycle endpoints ride free");
    assert!(
        rebuilt
            .modules_skipped
            .iter()
            .any(|skipped| skipped.reason.contains("(provider_partial)")),
        "the provider is admitted partially, not refused whole: {:?}",
        rebuilt.modules_skipped
    );
    let delta = plan.extend_exact(rebuilt).unwrap();
    assert_eq!(
        delta.new.len(),
        60,
        "only the free lifecycle endpoints attach"
    );
    assert_eq!(
        plan.slots
            .iter()
            .filter(|slot| slot.object == PinnedObjectId(90))
            .count(),
        60
    );
}

/// Same-target revival: a provider that leaves and returns while its
/// retired slots are cleared reoccupies its old indices — the slot
/// count does not grow, so churn stops burning the lifetime budget.
/// The retired keys are remembered at retirement (no manual setup).
#[test]
fn revived_target_keeps_its_slot_index() {
    let provider = provider_with_tables(91, "/opt/churn-pkcs11.so", 1, 68, true);
    let mut plan = scoped_plan(std::slice::from_ref(&provider), AdmissionScope::Shared);
    assert_eq!(plan.slots.len(), 68);
    let rebuilt = plan.rebuild_from_sources(&[], &[], &PinnedObjects::empty());
    let delta = plan.extend_exact(rebuilt).unwrap();
    assert_eq!(delta.retire.len(), 68, "absence retires every target");
    assert_eq!(
        plan.retired_keys.len(),
        68,
        "retirement remembers every retired key"
    );
    // The engine cleared every retired slot (links gone, counts final).
    plan.revivable.clone_from(&plan.retired_keys);
    let rebuilt = plan.rebuild_from_sources(&[provider], &[], &PinnedObjects::empty());
    assert!(
        rebuilt.modules_skipped.is_empty(),
        "revival costs no new slot: {:?}",
        rebuilt.modules_skipped
    );
    let delta = plan.extend_exact(rebuilt).unwrap();
    assert_eq!(plan.slots.len(), 68, "no fresh slot minted");
    assert!(plan.retired_slots.is_empty(), "nothing stays retired");
    assert!(
        plan.retired_keys.is_empty(),
        "revived keys leave the memory"
    );
    assert!(plan.revivable.is_empty(), "revival consumes its clearance");
    let revived: Vec<u32> = delta.new.iter().map(|slot| slot.index).collect();
    assert_eq!(
        revived,
        (0..68).collect::<Vec<_>>(),
        "delta.new reoccupies the old indices"
    );
}

/// Revival needs the same names: a reappearance whose rebuilt slots
/// carry changed names takes fresh slots, never the retired indices
/// — counts from a different function must not continue. (Scan slots
/// without authorized names all read `unknown`, so the change is
/// applied to the rebuilt slots directly, as changed evidence
/// would produce.)
#[test]
fn revival_refused_when_names_change() {
    let module = provider_with_tables(92, "/opt/renamed-pkcs11.so", 1, 4, false);
    let mut plan = scoped_plan(std::slice::from_ref(&module), AdmissionScope::Shared);
    let retired_names = plan.slots[0].names.clone();
    let rebuilt = plan.rebuild_from_sources(&[], &[], &PinnedObjects::empty());
    plan.extend_exact(rebuilt).unwrap();
    plan.revivable.clone_from(&plan.retired_keys);
    let mut rebuilt =
        plan.rebuild_from_sources(std::slice::from_ref(&module), &[], &PinnedObjects::empty());
    for slot in &mut rebuilt.slots {
        slot.names = vec!["C_Encrypt".into()];
    }
    assert_ne!(
        rebuilt.slots[0].names, retired_names,
        "the rebuilt names changed"
    );
    let delta = plan.extend_exact(rebuilt).unwrap();
    assert_eq!(plan.slots.len(), 8, "renamed targets take fresh slots");
    assert!(
        delta.new.iter().all(|slot| slot.index >= 4),
        "no retired index is reoccupied"
    );
}

/// Revival needs engine clearance: a retired target that reappears
/// without it takes a fresh slot — an unfinalized retired slot is
/// never reclaimed, even when the budget has room.
#[test]
fn unfinalized_retired_slot_is_never_reused() {
    let provider = provider_with_tables(93, "/opt/return-pkcs11.so", 1, 68, true);
    let mut plan = scoped_plan(std::slice::from_ref(&provider), AdmissionScope::Shared);
    let rebuilt = plan.rebuild_from_sources(&[], &[], &PinnedObjects::empty());
    plan.extend_exact(rebuilt).unwrap();
    assert!(plan.revivable.is_empty(), "no clearance without the engine");
    let rebuilt = plan.rebuild_from_sources(&[provider], &[], &PinnedObjects::empty());
    let delta = plan.extend_exact(rebuilt).unwrap();
    assert_eq!(plan.slots.len(), 136, "fresh slots beside the retired ones");
    assert!(
        delta.new.iter().all(|slot| slot.index >= 68),
        "no retired index is reoccupied"
    );
}

/// Counters publish by position, so retired slots never revive there:
/// under a tight budget the reappearance is refused (charged fresh),
/// and under room it takes fresh indices.
#[test]
fn counters_policy_never_revives_retired_slots() {
    for (budget, refused) in [(100usize, true), (200usize, false)] {
        let policy =
            AdmissionPolicy::counters(crate::capacity::CounterBudget::new(budget as u64).unwrap());
        let provider = provider_with_tables(94, "/opt/counter-pkcs11.so", 1, 68, true);
        let first = build_from_sources_for_policy(
            std::slice::from_ref(&provider),
            &[],
            &PinnedObjects::empty(),
            policy,
        );
        assert_eq!(first.slots.len(), 68);
        let mut plan = first;
        let rebuilt = plan.rebuild_from_sources(&[], &[], &PinnedObjects::empty());
        plan.extend_exact(rebuilt).unwrap();
        plan.revivable.clone_from(&plan.retired_keys);
        let rebuilt = plan.rebuild_from_sources(
            std::slice::from_ref(&provider),
            &[],
            &PinnedObjects::empty(),
        );
        if refused {
            assert_eq!(
                slots_of(&rebuilt, 94),
                0,
                "a tight counter budget charges the reappearance fresh"
            );
            assert!(
                !rebuilt.modules_skipped.is_empty(),
                "and refuses it honestly"
            );
        } else {
            let delta = plan.extend_exact(rebuilt).unwrap();
            assert_eq!(plan.slots.len(), 136, "fresh slots beside the retired ones");
            assert!(
                delta.new.iter().all(|slot| slot.index >= 68),
                "no retired index is reoccupied under Counters"
            );
        }
    }
}

/// Plan-level retirement remembers the key: `deactivate` records the
/// retired position beside the key it drops from the attach index.
#[test]
fn deactivate_remembers_the_retired_key() {
    let provider = provider_with_tables(95, "/opt/gone-pkcs11.so", 1, 2, true);
    let mut plan = scoped_plan(std::slice::from_ref(&provider), AdmissionScope::Shared);
    plan.deactivate(1);
    assert_eq!(plan.retired_keys.len(), 1);
    let key = AttachKey::of(&plan.slots[1]);
    assert_eq!(
        plan.retired_keys.get(&key),
        Some(&RetiredPositions::at(
            plan.slots[1].descriptor_index != 0,
            1
        )),
        "the retired generation is remembered under its own shape"
    );
    assert!(!plan.slot_by_key.contains_key(&key));
}

/// Tail withdrawal keeps the revival memory consistent: withdrawn
/// cells leave it, surviving cells keep their positions, and excised
/// cells remap theirs.
#[test]
fn tail_withdrawal_keeps_revival_bookkeeping_consistent() {
    let provider = provider_with_tables(96, "/opt/tail-pkcs11.so", 1, 4, true);
    let mut plan = scoped_plan(std::slice::from_ref(&provider), AdmissionScope::Shared);
    plan.deactivate(1);
    plan.deactivate(3);
    let key_of = |plan: &AttachPlan, position: usize| AttachKey::of(&plan.slots[position]);
    let key1 = key_of(&plan, 1);
    let key3 = key_of(&plan, 3);
    let sem1 = plan.slots[1].descriptor_index != 0;
    let sem3 = plan.slots[3].descriptor_index != 0;
    plan.revivable.insert(key1, RetiredPositions::at(sem1, 1));
    plan.revivable.insert(key3, RetiredPositions::at(sem3, 3));
    // A wholly inactive tail is withdrawn with its memories.
    plan.withdraw_unlinked_additions(3);
    assert_eq!(plan.slots.len(), 3);
    assert!(
        !plan.retired_keys.contains_key(&key3),
        "withdrawn cells leave memory"
    );
    assert!(
        !plan.revivable.contains_key(&key3),
        "withdrawn cells leave revivable"
    );
    assert_eq!(
        plan.retired_keys.get(&key1),
        Some(&RetiredPositions::at(sem1, 1)),
        "survivors stay"
    );
    assert_eq!(
        plan.revivable.get(&key1),
        Some(&RetiredPositions::at(sem1, 1)),
        "survivors stay revivable"
    );
    // Excising an inactive tail cell remaps the survivors after it.
    plan.deactivate(2);
    let key2 = key_of(&plan, 2);
    let sem2 = plan.slots[2].descriptor_index != 0;
    plan.revivable.insert(key2, RetiredPositions::at(sem2, 2));
    let map = plan.excise_unlinked_tail_cells(1, &BTreeSet::from([1]));
    assert_eq!(map[1], u32::MAX, "the excised cell is gone");
    assert_eq!(plan.slots.len(), 2);
    assert_eq!(
        plan.retired_keys.get(&key2),
        Some(&RetiredPositions::at(sem2, 1)),
        "remapped down"
    );
    assert_eq!(
        plan.revivable.get(&key2),
        Some(&RetiredPositions::at(sem2, 1)),
        "remapped down"
    );
    assert!(
        !plan.retired_keys.contains_key(&key1),
        "excised leaves memory"
    );
}

/// The partial-admission tier contract: lifecycle first, crypto
/// families and object operations next, everything else last.
#[test]
fn partial_tiers_classify_lifecycle_crypto_and_rest() {
    for name in [
        "C_Initialize",
        "C_Finalize",
        "C_GetSlotList",
        "C_Login",
        "C_GenerateRandom",
    ] {
        assert_eq!(partial_tier(name), 0, "{name} is lifecycle");
    }
    for name in [
        "C_SignInit",
        "C_Sign",
        "C_Verify",
        "C_EncryptUpdate",
        "C_DecryptFinal",
        "C_DigestInit",
        "C_FindObjects",
        "C_GenerateKey",
        "C_CreateObject",
    ] {
        assert_eq!(partial_tier(name), 1, "{name} is a crypto operation");
    }
    for name in [
        "C_GetInfo",
        "C_CancelFunction",
        "C_CopyObject",
        "C_Bogus",
        "unknown",
    ] {
        assert_eq!(partial_tier(name), 2, "{name} is the rest");
    }
    for (name, family) in [
        ("C_SignInit", 0),
        ("C_Sign", 0),
        ("C_VerifyFinal", 1),
        ("C_Encrypt", 2),
        ("C_DecryptUpdate", 3),
        ("C_DigestKey", 4),
        ("C_FindObjectsFinal", 5),
    ] {
        assert_eq!(partial_family(name), Some(family), "{name} families");
    }
    for name in ["C_GenerateKey", "C_Initialize", "C_GetInfo", "C_Bogus"] {
        assert_eq!(partial_family(name), None, "{name} has no family");
    }
}

/// A single-table provider with real function names at 8-byte
/// intervals, for tier twins. Heuristic (tiers resolve by ordinal).
fn named_table_provider(inode: u32, path: &str, names: &[&'static str]) -> ReconciledModule {
    let mut module = provider_with_tables(inode, path, 1, names.len(), false);
    let targets: Vec<(&'static str, u32, u64)> = names
        .iter()
        .enumerate()
        .map(|(entry, name)| (*name, inode, (entry * 8) as u64))
        .collect();
    replace_table_targets(&mut module, 0, &targets);
    module
}

/// Function-level partial admission: a 68-entry heuristic provider
/// with 40 slots free under its ceiling attaches its 40 most
/// important endpoints — never refused whole — with a named
/// `(provider_partial)` gap.
#[test]
fn partial_admission_attaches_important_functions() {
    let names: Vec<&'static str> = pkcs11_module::FUNCTION_LIST_FIELDS
        .iter()
        .map(|field| field.name)
        .collect();
    assert_eq!(names.len(), 68);
    let free = 40;
    let filler = provider_with_tables(
        51,
        "/opt/filler.so",
        1,
        MAX_SLOTS as usize - shared_scope_reserve(MAX_SLOTS as usize) - free,
        true,
    );
    let provider = named_table_provider(52, "/opt/trust.so", &names);
    let shared = scoped_plan(&[filler, provider], AdmissionScope::Shared);
    assert_eq!(
        slots_of(&shared, 51),
        MAX_SLOTS as usize - shared_scope_reserve(MAX_SLOTS as usize) - free,
        "filler admitted whole"
    );
    assert_eq!(
        slots_of(&shared, 52),
        40,
        "the 40 most important endpoints attach"
    );
    let partial = refusal_of(&shared, "/opt/trust.so").expect("partial gap reported");
    assert!(
        partial.reason.contains("40 of 68 endpoints attached")
            && partial.reason.contains("(provider_partial)"),
        "needed versus attached: {}",
        partial.reason
    );
    assert!(
        is_provider_partial(&partial.reason) && is_partial_coverage(&partial.reason),
        "recognized as partial coverage: {}",
        partial.reason
    );
    assert!(
        whole_refusal_needed_count(&partial.reason).is_none(),
        "never a whole refusal: {}",
        partial.reason
    );
    let kind = shared
        .refused_modules_typed()
        .find(|(_, skipped, _)| skipped.subject == "/opt/trust.so")
        .map(|(_, _, kind)| kind);
    assert_eq!(kind, Some(RefusalKind::ProviderPartial));
}

/// Function-level partial admission spans published tables: a
/// corroborated 213-demand provider with 100 free attaches 100
/// endpoints across its tables. Published-union atomicity is
/// replaced only on this fallback path.
#[test]
fn partial_admission_spans_published_tables() {
    let mut names: Vec<&'static str> = pkcs11_module::FUNCTION_LIST_FIELDS
        .iter()
        .map(|field| field.name)
        .collect();
    names.extend(["C_GetInfo", "C_CancelFunction", "C_GetFunctionStatus"]);
    assert_eq!(names.len(), 71);
    let mut provider = provider_with_linked_tables(53, "/opt/softokn.so", 3, 71);
    for table in 0..3 {
        let targets: Vec<(&'static str, u32, u64)> = names
            .iter()
            .enumerate()
            .map(|(entry, name)| (*name, 53, (table * 71 + entry) as u64 * 8))
            .collect();
        replace_table_targets(&mut provider, table, &targets);
    }
    // Small-first decides every filler (each under the provider's
    // demand) before the provider, crowding all but 100 slots.
    let crowded = MAX_SLOTS as usize - 100;
    let mut modules: Vec<ReconciledModule> = (0..10usize)
        .map(|filler| {
            let entries = crowded / 10 + usize::from(filler < crowded % 10);
            provider_with_tables(100 + filler as u32, "/opt/filler.so", 1, entries, true)
        })
        .collect();
    let filled: usize = modules
        .iter()
        .map(|module| module.scanned.tables[0].entries.len())
        .sum();
    assert_eq!(filled, crowded);
    modules.push(provider);
    let shared = scoped_plan(&modules, AdmissionScope::Shared);
    assert_eq!(
        shared.slots.len() - slots_of(&shared, 53),
        filled,
        "fillers admitted whole"
    );
    assert_eq!(slots_of(&shared, 53), 100, "100 endpoints across tables");
    let partial = refusal_of(&shared, "/opt/softokn.so").expect("partial gap reported");
    assert!(
        partial.reason.contains("100 of 213 endpoints attached")
            && partial.reason.contains("(provider_partial)"),
        "needed versus attached: {}",
        partial.reason
    );
    assert!(
        is_provider_partial(&partial.reason) && is_partial_coverage(&partial.reason),
        "recognized as partial coverage: {}",
        partial.reason
    );
}

/// Function-level partial admission keeps operation families
/// closed: an admitted family is admitted whole, and no
/// continuation attaches without its Init — asserted over the
/// built plan's observable slot names.
#[test]
fn partial_admission_keeps_operation_families_closed() {
    let names = [
        "C_Initialize",
        "C_Finalize",
        "C_GetSlotList",
        "C_GetSlotInfo",
        "C_GetTokenInfo",
        "C_OpenSession",
        "C_CloseSession",
        "C_CloseAllSessions",
        "C_GetSessionInfo",
        "C_Login",
        "C_Logout",
        "C_GetMechanismList",
        "C_GetMechanismInfo",
        "C_GenerateRandom",
        "C_SignInit",
        "C_Sign",
        "C_SignUpdate",
        "C_SignFinal",
        "C_VerifyInit",
        "C_Verify",
        "C_VerifyUpdate",
        "C_VerifyFinal",
        "C_EncryptInit",
        "C_Encrypt",
        "C_EncryptUpdate",
        "C_EncryptFinal",
        "C_GetInfo",
        "C_GetFunctionList",
        "C_CancelFunction",
        "C_GetFunctionStatus",
    ];
    let mut provider = provider_with_linked_tables(54, "/opt/family.so", 1, names.len());
    let targets: Vec<(&'static str, u32, u64)> = names
        .iter()
        .enumerate()
        .map(|(entry, name)| (*name, 54, (entry * 8) as u64))
        .collect();
    replace_table_targets(&mut provider, 0, &targets);
    // Small-first decides every filler (each under the provider's
    // demand) before the provider, crowding all but 19 slots.
    let crowded = MAX_SLOTS as usize - 19;
    let mut modules: Vec<ReconciledModule> = (0..73usize)
        .map(|filler| {
            let entries = crowded / 73 + usize::from(filler < crowded % 73);
            provider_with_tables(100 + filler as u32, "/opt/filler.so", 1, entries, true)
        })
        .collect();
    let filled: usize = modules
        .iter()
        .map(|module| module.scanned.tables[0].entries.len())
        .sum();
    assert_eq!(filled, crowded);
    modules.push(provider);
    let shared = scoped_plan(&modules, AdmissionScope::Shared);
    assert_eq!(slots_of(&shared, 54), 19, "tier-0 plus one family plus one");
    let attached: BTreeSet<&str> = shared
        .slots
        .iter()
        .filter(|slot| slot.object == PinnedObjectId(54))
        .flat_map(|slot| slot.names.iter().map(String::as_str))
        .collect();
    for family in [
        ["C_SignInit", "C_Sign", "C_SignUpdate", "C_SignFinal"],
        [
            "C_VerifyInit",
            "C_Verify",
            "C_VerifyUpdate",
            "C_VerifyFinal",
        ],
        [
            "C_EncryptInit",
            "C_Encrypt",
            "C_EncryptUpdate",
            "C_EncryptFinal",
        ],
    ] {
        let present = family
            .iter()
            .filter(|name| attached.contains(*name))
            .count();
        assert!(
            present == 0 || present == family.len(),
            "a family admits whole or not at all: {family:?} has {present} attached"
        );
    }
    assert!(
        ["C_SignInit", "C_VerifyInit", "C_EncryptInit"]
            .iter()
            .any(|init| attached.contains(*init)),
        "one family fits beside tier-0: {attached:?}"
    );
}

/// Operator-attested modules stay whole-or-refused: a manifest
/// module over budget is refused whole, never attached in part.
#[test]
fn partial_admission_refuses_manifest_modules_whole() {
    let functions: Vec<FunctionRecord> = (0..MAX_SLOTS as u64 + 1)
        .map(|entry| resolved("C_Sign", 0x1000 + entry * 8))
        .collect();
    let manifest = manifest_with(functions);
    let plan = build_from_sources_with(
        &[],
        std::slice::from_ref(&manifest),
        &[],
        |key, _| u32::try_from(key.inode).ok().map(PinnedObjectId),
        |_, _| true,
        None,
        None,
        ExistingAllocation {
            slots: 0,
            active: &BTreeMap::new(),
            revivable: &BTreeMap::new(),
            retired_keys: &BTreeMap::new(),
            retired_slots: &BTreeSet::new(),
            prior_slots: &[],
            prior_identities: &BTreeMap::new(),
            owned: &BTreeMap::new(),
            first_plan: None,
            first_plan_had_provider: false,
        },
        false,
        AdmissionPolicy::detailed(),
        AdmissionScope::Shared,
        false,
    );
    assert_eq!(plan.slots.len(), 0, "nothing attaches");
    assert_eq!(plan.modules_skipped.len(), 1, "{:?}", plan.modules_skipped);
    assert!(
        !is_partial_coverage(&plan.modules_skipped[0].reason),
        "a manifest module is refused whole: {}",
        plan.modules_skipped[0].reason
    );
}

/// Shared scope admits the small provider before the big one: two
/// corroborated groups where only one fits whole, the big group
/// holding the smaller `(dev, inode)` key — inode luck must not
/// decide what a capture sees.
#[test]
fn shared_scope_admits_small_provider_before_big() {
    let big_demand = MAX_SLOTS as usize - 112;
    let small_demand = 200;
    let big = provider_with_tables(71, "/opt/big.so", 1, big_demand, true);
    let small = provider_with_tables(72, "/opt/small.so", 1, small_demand, true);
    let shared = scoped_plan(&[big, small], AdmissionScope::Shared);
    assert_eq!(
        slots_of(&shared, 72),
        small_demand,
        "the small provider admits whole"
    );
    assert_eq!(slots_of(&shared, 71), 0, "the big provider does not fit");
    let refusal = refusal_of(&shared, "/opt/big.so").expect("whole refusal reported");
    assert_eq!(
        whole_refusal_needed_count(&refusal.reason),
        Some(big_demand),
        "the complete fresh demand: {}",
        refusal.reason
    );
}

/// Counters keep their complete union: an over-budget module is
/// refused whole, never attached in part.
#[test]
fn partial_admission_refuses_counters_modules_whole() {
    let policy = AdmissionPolicy::counters(crate::capacity::CounterBudget::new(100).unwrap());
    let filler = provider_with_tables(61, "/opt/filler.so", 1, 60, true);
    let provider = provider_with_tables(62, "/opt/counter.so", 1, 68, false);
    let plan =
        build_from_sources_for_policy(&[filler, provider], &[], &PinnedObjects::empty(), policy);
    assert_eq!(slots_of(&plan, 61), 60, "filler admitted whole");
    assert_eq!(slots_of(&plan, 62), 0, "nothing attaches");
    let refusal = refusal_of(&plan, "/opt/counter.so").expect("whole refusal reported");
    assert!(
        !is_partial_coverage(&refusal.reason),
        "a counter module is refused whole: {}",
        refusal.reason
    );
}

/// The published-union exception to the strongest-table rule: a fresh
/// shared-scope provider whose corroborated (published) tables together
/// exceed the remaining budget is refused whole even when its strongest
/// single published table fits. Published tables stay atomic.
#[test]
fn shared_scope_refuses_a_provider_whose_published_union_exceeds_the_budget_whole() {
    // Small-first decides the filler before the published module, so
    // the filler stays small and the union stays big: the union
    // exceeds the remaining budget, but either table alone fits.
    let filler = provider_with_tables(51, "/opt/filler.so", 1, 150, true);
    let published = provider_with_tables(52, "/opt/published.so", 2, 1000, true);
    let shared = scoped_plan(&[filler, published], AdmissionScope::Shared);

    assert_eq!(slots_of(&shared, 51), 150, "filler admitted whole");
    assert_eq!(
        slots_of(&shared, 52),
        0,
        "the published union is refused whole"
    );
    let refusal = refusal_of(&shared, "/opt/published.so").expect("whole refusal reported");
    assert_eq!(
        whole_refusal_needed_count(&refusal.reason),
        Some(2000),
        "the complete fresh demand: {}",
        refusal.reason
    );
    assert!(
        !is_provider_prefix(&refusal.reason),
        "the remainder is not a named prefix gap: {}",
        refusal.reason
    );
}

/// The provider-prefix classifier must not false-positive on a whole
/// refusal whose holder path names the tag: holder paths are
/// target-controlled labels interpolated verbatim into the refusal.
#[test]
fn provider_prefix_classifier_ignores_holder_paths_naming_the_tag() {
    let whole = "module needs 150 more; only 512 attach slots are available; 400 are in use \
             (400 active, 0 retired; held by /opt/(provider_prefix)/lib.so 400) - refusing to attach \
             a prefix; to capture one provider, name it with --module <path>; to free slots, exclude \
             an unneeded module with --exclude-module <name>";
    assert!(
        whole_refusal_needed_count(whole).is_some(),
        "the pin is a whole refusal: {whole}"
    );
    assert!(
        !is_provider_prefix(whole),
        "a holder path naming the tag is not a prefix: {whole}"
    );
    for prefix in [
        "100 of 150 endpoints attached; calls through the others are not counted (provider_prefix)",
        "300 of 600 endpoints attached; calls through the others are not counted; 128 are reserved \
             for providers with a corroborated function table (provider_prefix)",
    ] {
        assert!(
            is_provider_prefix(prefix),
            "a planner prefix stays recognized: {prefix}"
        );
    }
}

/// The shared partial-coverage classifier joins the three partial
/// kinds — growth omission, closure prefix, provider prefix — and
/// refuses every whole shape, including a holder path naming a tag.
#[test]
fn partial_coverage_classifier_joins_the_three_partial_kinds() {
    for partial in [
        "admitted module needs 2 more; only 512 attach slots are available; 511 are in use - \
             2 endpoints not attached; kept its 511 attached endpoints",
        "2 of 67 template tables attached; calls through the others are not counted (closure_prefix)",
        "300 of 600 endpoints attached; calls through the others are not counted (provider_prefix)",
    ] {
        assert!(
            is_partial_coverage(partial),
            "a partial gap must classify partial: {partial}"
        );
    }
    for whole in [
        "module needs 150 more; only 512 attach slots are available; 400 are in use \
             (400 active, 0 retired; held by /opt/(provider_prefix)/lib.so 400) - refusing to attach \
             a prefix",
        "module needs 150 more; only 512 attach slots are available; 400 are in use \
             (400 active, 0 retired; held by /opt/template tables attached; calls through the others \
             are not counted/lib.so 400) - refusing to attach a prefix",
        "module needs 5966 more; only 512 attach slots are available - refusing to attach a prefix \
             of its 67 lookalike function tables (a proxy closure array is admitted whole, as a prefix \
             when mapped before the capture's first plan beside a provider or named by the operator, or \
             as published tables)",
        "a proxy closure array alone in the capture's first plan, or mapped during the capture, \
             attaches only its published tables, and none of its 67 lookalike function tables is \
             published yet (a proxy closure array is admitted whole, as a prefix when mapped before \
             the capture's first plan beside a provider or named by the operator, or as published tables)",
    ] {
        assert!(
            !is_partial_coverage(whole),
            "a whole refusal must not classify partial: {whole}"
        );
    }
}

/// Healthy twin: a shared-scope provider that fits whole is still
/// admitted whole with no gap — the prefix path only runs when whole
/// does not fit.
#[test]
fn shared_scope_admits_an_exact_fit_provider_whole_without_a_gap() {
    let filler = provider_with_tables(51, "/opt/filler.so", 1, 300, true);
    let exact = provider_with_tables(52, "/opt/exact.so", 1, 84, false);
    let shared = scoped_plan(&[filler, exact], AdmissionScope::Shared);

    assert_eq!(slots_of(&shared, 51), 300, "filler admitted whole");
    assert_eq!(slots_of(&shared, 52), 84, "exact fit admitted whole");
    assert!(
        shared.modules_skipped.is_empty(),
        "whole admission carries no gap: {:?}",
        shared.modules_skipped
    );
}

/// Controller ruling (remedies): a provider refused whole names its
/// remedies in the reason itself — terminal text and JSON share it —
/// in every scope: `--module` to capture it alone, `--exclude-module`
/// to free slots. Every pinned fact stays.
#[test]
fn provider_refusal_names_module_and_exclude_remedies_in_every_scope() {
    // Small-first decides the filler before the crowded module in
    // both scopes, so the filler stays small and the crowded demand
    // stays big.
    let crowded_demand = MAX_SLOTS as usize - 112;
    let filler = provider_with_tables(51, "/opt/filler.so", 1, 150, true);
    let crowded = provider_with_tables(52, "/opt/crowded.so", 1, crowded_demand, true);
    let modules = [filler, crowded];
    for scope in [AdmissionScope::Named, AdmissionScope::Shared] {
        let plan = scoped_plan(&modules, scope);
        assert_eq!(slots_of(&plan, 52), 0, "{scope:?}: refused whole");
        let refusal = refusal_of(&plan, "/opt/crowded.so").expect("refused whole");
        assert!(
            refusal.reason.contains("--module"),
            "{scope:?}: {}",
            refusal.reason
        );
        assert!(
            refusal.reason.contains("--exclude-module"),
            "{scope:?}: {}",
            refusal.reason
        );
        assert!(
            refusal
                .reason
                .contains(&format!("module needs {crowded_demand} more")),
            "{scope:?}: {}",
            refusal.reason
        );
        assert!(
            refusal.reason.contains("refusing to attach a prefix"),
            "{scope:?}: {}",
            refusal.reason
        );
    }
}

/// Controller ruling (remedies): `--counter-mode counts` is named only
/// for metrics captures without an explicit counter mode. The
/// inspect/inventory builders never set the flag, so their reasons never
/// name it.
#[test]
fn provider_refusal_names_counter_mode_only_for_metrics_captures() {
    // Small-first decides the filler before the crowded module in
    // both scopes, so the filler stays small and the crowded demand
    // stays big.
    let filler = provider_with_tables(51, "/opt/filler.so", 1, 150, true);
    let crowded = provider_with_tables(52, "/opt/crowded.so", 1, MAX_SLOTS as usize - 112, true);
    let modules = [filler, crowded];
    for scope in [AdmissionScope::Named, AdmissionScope::Shared] {
        let plain = scoped_plan(&modules, scope);
        let refusal = refusal_of(&plain, "/opt/crowded.so").expect("refused whole");
        assert!(
            !refusal.reason.contains("--counter-mode"),
            "{scope:?}: {}",
            refusal.reason
        );
        let metrics = scoped_plan_with_counter_hint(&modules, scope);
        let refusal = refusal_of(&metrics, "/opt/crowded.so").expect("refused whole");
        assert!(
            refusal.reason.contains("--counter-mode counts"),
            "{scope:?}: {}",
            refusal.reason
        );
    }
    for (label, plan) in [
        (
            "for_policy",
            build_from_sources_for_policy(
                &modules,
                &[],
                &PinnedObjects::empty(),
                AdmissionPolicy::detailed(),
            ),
        ),
        (
            "for_policy_scoped",
            build_from_sources_for_policy_scoped(
                &modules,
                &[],
                &PinnedObjects::empty(),
                AdmissionPolicy::detailed(),
                AdmissionScope::Shared,
            ),
        ),
    ] {
        let refusal = refusal_of(&plan, "/opt/crowded.so").expect("refused whole");
        assert!(
            !refusal.reason.contains("--counter-mode"),
            "{label}: {}",
            refusal.reason
        );
    }
}

/// Controller ruling (remedies): a refused closure array keeps its
/// specialized text. The gap line already says where its forwarded calls
/// are counted, so the provider remedies are not named there — not even
/// under a metrics capture.
#[test]
fn closure_array_refusal_keeps_its_specialized_text_without_new_remedies() {
    // A crowded-out provider disables the Part 0 prefix, so the closure
    // array is refused whole in both scopes.
    let filled = MAX_SLOTS as usize - 112;
    let filler = provider_with_tables(51, "/opt/filler.so", 1, filled, true);
    let crowded = provider_with_tables(52, "/opt/crowded.so", 1, 150, true);
    let closure = provider_with_tables(31, P11_KIT, 64, 103, false);
    let modules = [filler, crowded, closure];
    for scope in [AdmissionScope::Named, AdmissionScope::Shared] {
        for (label, plan) in [
            ("plain", scoped_plan(&modules, scope)),
            ("metrics", scoped_plan_with_counter_hint(&modules, scope)),
        ] {
            let refusal = refusal_of(&plan, P11_KIT).expect("closure refused whole");
            assert!(
                refusal.reason.contains("lookalike function tables"),
                "{scope:?}/{label}: {}",
                refusal.reason
            );
            assert!(
                !refusal.reason.contains("--exclude-module"),
                "{scope:?}/{label}: {}",
                refusal.reason
            );
            assert!(
                !refusal.reason.contains("--counter-mode"),
                "{scope:?}/{label}: {}",
                refusal.reason
            );
        }
    }
}

/// Uncorroborated modules leave the shared-scope reserve free, and a
/// corroborated provider arriving later in the capture is admitted into
/// it. The refusal says the reserve is why.
#[test]
fn shared_scope_reserve_holds_room_for_a_later_corroborated_provider() {
    let reserve = shared_scope_reserve(MAX_SLOTS as usize);
    assert_eq!(
        reserve,
        (MAX_SLOTS as usize / 4).max(104),
        "a quarter of the budget, never under one whole 3.2 function list"
    );
    let open = MAX_SLOTS as usize - reserve;
    // Three equal halves: small-first decides all three by key
    // order, the first two tile the open budget exactly, and the
    // reserve refuses the third.
    let half = open / 2;
    let first = provider_with_tables(61, "/opt/ambient-a.so", 1, half, false);
    let second = provider_with_tables(62, "/opt/ambient-b.so", 1, half, false);
    let third = provider_with_tables(63, "/opt/ambient-c.so", 1, half, false);
    let ambient = [first, second, third];

    let mut plan = scoped_plan(&ambient, AdmissionScope::Shared);
    assert_eq!(
        plan.slots.len(),
        open,
        "heuristic modules stop at the reserve"
    );
    assert_eq!(slots_of(&plan, 63), 0);
    let refusal = refusal_of(&plan, "/opt/ambient-c.so").expect("refused at the reserve");
    assert!(
        refusal.reason.contains(&format!(
            "{open} are in use ({open} active, 0 retired; held by /opt/ambient-a.so {}, \
                 /opt/ambient-b.so {}); {reserve} are reserved for providers with a \
                 corroborated function table - refusing to attach a prefix;",
            open / 2,
            open / 2
        )),
        "{}",
        refusal.reason
    );

    let late = provider_with_tables(64, "/opt/late-provider.so", 1, reserve, true);
    let mut all = ambient.to_vec();
    all.push(late);
    let rebuilt = plan.rebuild_from_sources(&all, &[], &PinnedObjects::empty());
    assert_eq!(rebuilt.admission_scope(), AdmissionScope::Shared);
    assert_eq!(
        slots_of(&rebuilt, 64),
        reserve,
        "the late corroborated provider takes the reserve"
    );
    assert_eq!(
        slots_of(&rebuilt, 63),
        0,
        "the reserve stays closed to heuristics"
    );
    let delta = plan.extend_exact(rebuilt).unwrap();
    assert_eq!(delta.new.len(), reserve);
    assert_eq!(plan.slots.len(), MAX_SLOTS as usize);
}

/// A capacity refusal says how many allocated slots are live and how many
/// are retired — lifetime cells reused only when a cleared exact target
/// reclaims them — and which modules hold the live ones. Named scope with
/// retired churn keeps the Detailed reserve (initial builds keep no
/// reserve); the ending names the reserve and the remedies.
#[test]
fn capacity_refusal_names_active_and_retired_slots_and_their_holders() {
    let capacity = MAX_SLOTS as usize;
    let reserve = shared_scope_reserve(capacity);
    let kept = provider_with_tables(71, "/opt/kept.so", 1, capacity - 212, false);
    let ended = provider_with_tables(72, "/opt/ended.so", 1, 200, false);
    let late = provider_with_tables(73, "/opt/late.so", 1, 20, false);
    let mut plan = scoped_plan(&[kept.clone(), ended], AdmissionScope::Named);
    assert_eq!(plan.slots.len(), capacity - 12);
    let without_ended =
        plan.rebuild_from_sources(std::slice::from_ref(&kept), &[], &PinnedObjects::empty());
    let delta = plan.extend_exact(without_ended).unwrap();
    assert_eq!(delta.retire.len(), 200);

    let rebuilt = plan.rebuild_from_sources(&[kept, late], &[], &PinnedObjects::empty());

    let refusal = refusal_of(&rebuilt, "/opt/late.so").expect("refused");
    assert_eq!(
        refusal.reason,
        format!(
            "module needs 20 more; only {capacity} attach slots are available; {} are in \
                 use ({} active, 200 retired; held by /opt/kept.so {}); {reserve} are reserved \
                 for providers with a corroborated function table - refusing to attach a prefix; \
                 to capture one provider, name it with --module <path>; to free slots, exclude \
                 an unneeded module with --exclude-module <name>",
            capacity - 12,
            capacity - 212,
            capacity - 212,
        )
    );
}

/// An NSS-softokn-shaped provider: every table named by a standard
/// interface triple, so each carries publication evidence. `live_return`
/// stays false: linkage alone must authorize.
fn provider_with_linked_tables(
    inode: u32,
    path: &str,
    tables: usize,
    entries: usize,
) -> ReconciledModule {
    use crate::discovery::scan::ScannedInterface;

    let mut module = provider_with_tables(inode, path, tables, entries, false);
    module.scanned.interfaces = (0..tables)
        .map(|index| ScannedInterface {
            index,
            name_class: "exact_standard",
            name_lossy: Some("PKCS 11".into()),
            name_private: Some(b"PKCS 11".to_vec()),
            flags: 0,
            table: Some(index),
        })
        .collect();
    module
}

fn opaque_fifth_publication() -> ReconciledModule {
    let mut module = provider_with_tables(91, "/opt/opaque-published.so", 5, 1, false);
    for table in &mut module.scanned.tables {
        table.null_entries = pkcs11_module::FUNCTION_LIST_FIELDS
            .iter()
            .filter(|field| field.name != "C_Sign")
            .map(|field| field.name)
            .collect();
    }
    module.scanned.tables[4].live_return = true;
    module.scanned.interfaces.push(ScannedInterface {
        index: 0,
        name_class: "other",
        name_lossy: None,
        name_private: Some(b"OTHER".to_vec()),
        flags: 0,
        table: Some(4),
    });
    module
}

/// An opaque live-return publication admits its table without granting
/// semantic permission: the slots stay count-only and unauthorized.
/// Without the publication the five lookalikes are a closure array and
/// decide whole beside a provider — admitted whole here, since they
/// fit — with every name still `unknown` (alone they take no whole
/// under PA-9/C1).
#[test]
fn opaque_publication_admits_without_semantic_permission() {
    let observed = opaque_fifth_publication();
    let name_score = TableEvidenceScore {
        linked: false,
        live_return: false,
        manifest: false,
        exports: false,
        full_walk: true,
    };
    assert!(!table_name_authorized(&name_score));
    assert!(crate::discovery::scan::table_observation_authorized(
        &observed.scanned.tables[4],
        &name_score
    ));
    let plan = build_from_reconciled_modules(std::slice::from_ref(&observed));
    assert_eq!(plan.slots.len(), 5);
    assert_eq!(plan.uncorroborated_candidates, 0);
    assert!(
        plan.slots
            .iter()
            .all(|slot| !slot.semantic_authorized && slot.descriptor_index == 0)
    );

    let mut raw = observed;
    raw.scanned.tables[4].live_return = false;
    assert!(!crate::discovery::scan::table_observation_authorized(
        &raw.scanned.tables[4],
        &name_score
    ));
    // Closure-alone takes no whole under PA-9/C1, so the unobserved
    // shape decides beside a provider: whole, with unknown names.
    let sidecar = provider_with_tables(90, "/opt/sidecar.so", 1, 68, false);
    let plan = build_from_reconciled_modules(&[raw, sidecar]);
    assert_eq!(slots_of(&plan, 91), 5);
    assert_eq!(slots_of(&plan, 90), 68);
    assert_eq!(plan.uncorroborated_candidates, 0);
    assert!(
        plan.slots
            .iter()
            .filter(|slot| slot.object == PinnedObjectId(91))
            .all(|slot| slot.names == [UNKNOWN_FUNCTION_NAME] && !slot.semantic_authorized)
    );
}

#[test]
fn observed_publication_survives_a_stronger_unobserved_view_of_the_same_table() {
    let mut observed = opaque_fifth_publication();
    observed.scanned.tables[4].walk = "known_prefix";
    observed.scanned.tables[4]
        .null_entries
        .retain(|name| *name != "C_GetInfo");
    observed.scanned.tables[4].unpinned.push(Skipped {
        subject: "C_GetInfo".into(),
        reason: "unmapped".into(),
    });
    let mut raw = opaque_fifth_publication();
    raw.scanned.tables[4].live_return = false;
    raw.scanned.view = ProcessViewId(7);
    for modules in [[observed.clone(), raw.clone()], [raw, observed]] {
        let pieces: Vec<_> = modules.iter().map(lower_scanned).collect();
        let (class, lookalikes) = admission_class(&pieces);
        assert_eq!(class, AdmissionClass::Corroborated);
        assert_eq!(lookalikes, 4);
        let plan = build_from_reconciled_modules(&modules);
        assert_eq!(plan.slots.len(), 5);
        assert_eq!(plan.uncorroborated_candidates, 0);
    }
}

/// The multiple-interface/closure-array precedence problem: a provider
/// whose tables all carry publication evidence is corroborated however
/// many tables it has. Only *unresolved* lookalikes count toward the
/// closure-array threshold — the K4 cap and the closure-array class are
/// both about unresolved tables (module docs), and `Corroborated` reads
/// "at least one table with publication evidence".
#[test]
fn interface_linked_tables_do_not_count_as_closure_lookalikes() {
    let nss = provider_with_linked_tables(81, "/opt/nss-softokn.so", 6, 10);
    let (class, lookalikes) = admission_class(&[lower_scanned(&nss)]);
    assert_eq!(class, AdmissionClass::Corroborated);
    assert_eq!(lookalikes, 0);
}

/// The behavioral half of the precedence fix: in a shared scope the
/// corroborated multi-table provider admits ahead of a proxy closure
/// array in every discovery order. Within one class the fewer-table
/// object decides first, so the closure array carries fewer tables
/// than the provider: pre-fix both are closure arrays and the provider
/// loses; post-fix evidence beats count.
#[test]
fn shared_scope_admits_a_corroborated_multi_table_provider_ahead_of_closure_arrays() {
    let open = MAX_SLOTS as usize - shared_scope_reserve(MAX_SLOTS as usize);
    // The closure array fits on its own but not beside the provider.
    // Wide profile: the open pool grows to 1,584, so the closure
    // carries more entries per table; the table count stays below
    // the provider's, keeping the within-class order under test.
    let entries = if cfg!(feature = "wide-detailed-2112") {
        310
    } else {
        64
    };
    let closure = provider_with_tables(82, P11_KIT, 5, entries, false);
    let combined = 5 * entries + 6 * 11;
    assert_eq!(
        combined,
        if cfg!(feature = "wide-detailed-2112") {
            1616
        } else {
            386
        }
    );
    assert!(
        (5 * entries..combined).contains(&open),
        "the margin the test needs"
    );
    let nss = provider_with_linked_tables(83, "/opt/nss-softokn.so", 6, 11);
    for modules in [&[nss.clone(), closure.clone()], &[closure, nss]] {
        let plan = scoped_plan(modules, AdmissionScope::Shared);
        assert_eq!(slots_of(&plan, 83), 66, "the provider admits whole");
        // Route A: the Detailed closure attaches only published
        // tables (none), so it takes no slots beside the provider.
        assert_eq!(slots_of(&plan, 82), 0, "shared closure published-only");
        let refusal = refusal_of(&plan, P11_KIT).expect("gap reported");
        assert!(
            is_closure_awaiting_publication(&refusal.reason),
            "{}",
            refusal.reason
        );
        let settled = plan.rebuild_from_sources(modules, &[], &PinnedObjects::empty());
        assert_eq!(
            slots_of(&settled, 82),
            0,
            "shared closure stays published-only"
        );
        assert!(
            refusal_of(&settled, P11_KIT)
                .is_some_and(|gap| is_closure_awaiting_publication(&gap.reason)),
            "still awaiting publication, never a whole refusal"
        );
        assert!(
            refusal_of(&settled, "/opt/nss-softokn.so").is_none(),
            "the provider is admitted, never refused"
        );
    }
}

/// Unresolved lookalikes still dominate a mixed object: two linked
/// tables beside sixty bare decodes stay a closure array, and the
/// refusal counts the lookalikes (60), not the linked tables.
#[test]
fn unresolved_tables_still_make_a_mixed_object_a_closure_array() {
    let mut mixed = provider_with_tables(84, "/opt/mixed-array.so", 62, 1, false);
    mixed.scanned.interfaces = vec![
        crate::discovery::scan::ScannedInterface {
            index: 0,
            name_class: "exact_standard",
            name_lossy: Some("PKCS 11".into()),
            name_private: Some(b"PKCS 11".to_vec()),
            flags: 0,
            table: Some(0),
        },
        crate::discovery::scan::ScannedInterface {
            index: 1,
            name_class: "exact_standard",
            name_lossy: Some("PKCS 11".into()),
            name_private: Some(b"PKCS 11".to_vec()),
            flags: 0,
            table: Some(1),
        },
    ];
    let (class, lookalikes) = admission_class(&[lower_scanned(&mixed)]);
    assert_eq!(class, AdmissionClass::ClosureArray);
    assert_eq!(lookalikes, 60);
}

const OPENSC: &str = "/usr/lib/x86_64-linux-gnu/opensc-pkcs11.so";

/// PA-5 C1 main twin (reviewer's probe): a closure-first pass, then
/// trust, softhsm and opensc(104), each in its own rebuild with quiet
/// rebuilds in between. All three must be admitted in full in `run`,
/// Detailed and named scope; the mid-capture closure takes no prefix.
#[test]
fn closure_first_then_three_backends_each_in_own_rebuild_admits_all() {
    let p11_kit = provider_with_tables(31, P11_KIT, 64, 103, false);
    let trust = provider_with_tables(32, TRUST, 1, 68, false);
    let softhsm = provider_with_tables(33, SOFTHSM, 1, 68, false);
    let opensc = provider_with_tables(34, OPENSC, 1, 104, false);
    let empty = scoped_plan(&[], AdmissionScope::Named);
    let first =
        empty.rebuild_from_sources(std::slice::from_ref(&p11_kit), &[], &PinnedObjects::empty());
    let quiet =
        first.rebuild_from_sources(std::slice::from_ref(&p11_kit), &[], &PinnedObjects::empty());
    let with_trust = quiet.rebuild_from_sources(
        &[p11_kit.clone(), trust.clone()],
        &[],
        &PinnedObjects::empty(),
    );
    let quiet = with_trust.rebuild_from_sources(
        &[p11_kit.clone(), trust.clone()],
        &[],
        &PinnedObjects::empty(),
    );
    let with_softhsm = quiet.rebuild_from_sources(
        &[p11_kit.clone(), trust.clone(), softhsm.clone()],
        &[],
        &PinnedObjects::empty(),
    );
    let quiet = with_softhsm.rebuild_from_sources(
        &[p11_kit.clone(), trust.clone(), softhsm.clone()],
        &[],
        &PinnedObjects::empty(),
    );
    let all = quiet.rebuild_from_sources(
        &[p11_kit, trust, softhsm, opensc],
        &[],
        &PinnedObjects::empty(),
    );
    assert_eq!(slots_of(&all, 32), 68, "trust admitted in full");
    assert_eq!(slots_of(&all, 33), 68, "softhsm admitted in full");
    assert_eq!(
        slots_of(&all, 34),
        104,
        "opensc admitted in full, not starved by the prefix"
    );
    assert_eq!(
        slots_of(&all, 31),
        0,
        "mid-capture closure takes no heuristic prefix"
    );
}

/// PA-9/C1 twin (reviewer's `--pid` probe): the capture attaches to a
/// running process with libp11-kit mapped but its backends not yet
/// loaded, so the first plan holds the closure alone. The closure takes
/// no heuristic prefix — published tables only, like a mid-capture one —
/// and every backend arriving later in one rebuild still fits: 68/68/104
/// with the closure at 0, never the held 309 that starved the third
/// backend ("needs 104 more … 445 in use … held by libp11-kit 309").
#[test]
fn closure_alone_in_first_plan_leaves_room_for_backends_arriving_together() {
    let p11_kit = provider_with_tables(31, P11_KIT, 64, 103, false);
    let trust = provider_with_tables(32, TRUST, 1, 68, false);
    let softhsm = provider_with_tables(33, SOFTHSM, 1, 68, false);
    let opensc = provider_with_tables(34, OPENSC, 1, 104, false);
    let first = scoped_plan(std::slice::from_ref(&p11_kit), AdmissionScope::Named);
    let rebuilt = first.rebuild_from_sources(
        &[p11_kit, trust, softhsm, opensc],
        &[],
        &PinnedObjects::empty(),
    );
    // The backends first: starvation is what this twin guards, so it
    // must be the first failure a regression shows.
    assert_eq!(slots_of(&rebuilt, 32), 68, "trust fits");
    assert_eq!(slots_of(&rebuilt, 33), 68, "softhsm fits");
    assert_eq!(slots_of(&rebuilt, 34), 104, "opensc fits, not starved");
    assert_eq!(
        slots_of(&rebuilt, 31),
        0,
        "closure stays at published-only, never a held prefix"
    );
    assert_eq!(slots_of(&first, 31), 0, "closure alone takes no prefix");
    assert!(
        refusal_of(&first, P11_KIT).is_some(),
        "closure alone is refused whole, never silent: {:?}",
        first.modules_skipped
    );
}

/// PA-9/C1 twin, lazy-start shape: the first plan holds the closure
/// alone, and each backend arrives in its own rebuild (one lazy `dlopen`
/// at a time). Each is admitted in full; the closure never prefixes.
#[test]
fn closure_alone_in_first_plan_leaves_room_for_backends_arriving_lazily() {
    let p11_kit = provider_with_tables(31, P11_KIT, 64, 103, false);
    let trust = provider_with_tables(32, TRUST, 1, 68, false);
    let softhsm = provider_with_tables(33, SOFTHSM, 1, 68, false);
    let opensc = provider_with_tables(34, OPENSC, 1, 104, false);
    let first = scoped_plan(std::slice::from_ref(&p11_kit), AdmissionScope::Named);
    let with_trust = first.rebuild_from_sources(
        &[p11_kit.clone(), trust.clone()],
        &[],
        &PinnedObjects::empty(),
    );
    // Backends before the closure at every step: starvation is the
    // first failure a regression shows.
    assert_eq!(slots_of(&with_trust, 32), 68, "trust admitted in full");
    assert_eq!(slots_of(&with_trust, 31), 0, "no prefix after trust");
    let with_softhsm = with_trust.rebuild_from_sources(
        &[p11_kit.clone(), trust.clone(), softhsm.clone()],
        &[],
        &PinnedObjects::empty(),
    );
    assert_eq!(slots_of(&with_softhsm, 33), 68, "softhsm admitted in full");
    assert_eq!(slots_of(&with_softhsm, 32), 68, "trust stays attached");
    assert_eq!(slots_of(&with_softhsm, 31), 0, "no prefix after softhsm");
    let all = with_softhsm.rebuild_from_sources(
        &[p11_kit, trust, softhsm, opensc],
        &[],
        &PinnedObjects::empty(),
    );
    assert_eq!(slots_of(&all, 34), 104, "opensc admitted in full");
    assert_eq!(slots_of(&all, 33), 68, "softhsm stays attached");
    assert_eq!(slots_of(&all, 32), 68, "trust stays attached");
    assert_eq!(slots_of(&all, 31), 0, "no prefix after opensc");
    assert_eq!(slots_of(&first, 31), 0, "closure alone takes no prefix");
}

/// Remote-client exception: an operator-named closure alone in the
/// first plan keeps its reserve-capped prefix.
#[test]
fn named_closure_alone_in_first_plan_keeps_its_prefix() {
    let mut p11_kit = provider_with_tables(31, P11_KIT, 64, 103, false);
    p11_kit.scanned.module_hint = Some(std::path::PathBuf::from(P11_KIT));
    let first = scoped_plan(std::slice::from_ref(&p11_kit), AdmissionScope::Named);
    let tables = named_closure_prefix_tables();
    assert_eq!(
        slots_of(&first, 31),
        tables * 103,
        "the named closure keeps its prefix"
    );
    let partial = refusal_of(&first, P11_KIT).expect("prefix partial reported");
    assert!(
        partial
            .reason
            .contains(&format!("{tables} of 64 template tables attached")),
        "{}",
        partial.reason
    );
}

/// PA-9/C1 guard: only a provider the first plan admitted onto a slot
/// grants the late-start prefix. A provider refused whole beside the
/// closure leaves it as alone as no provider: once that provider is
/// gone, the closure still admits only its published tables (none
/// here), and the backend arriving after it is admitted in full.
#[test]
fn refused_provider_in_first_plan_grants_the_closure_no_prefix() {
    let big = provider_with_tables(50, "/opt/big.so", 1, MAX_SLOTS as usize + 88, false);
    let p11_kit = provider_with_tables(31, P11_KIT, 64, 103, false);
    let trust = provider_with_tables(32, TRUST, 1, 68, false);
    let first = scoped_plan(&[big, p11_kit.clone()], AdmissionScope::Named);
    assert_eq!(slots_of(&first, 50), 0, "oversized provider refused whole");
    assert_eq!(slots_of(&first, 31), 0, "no prefix behind the loss");
    let alone =
        first.rebuild_from_sources(std::slice::from_ref(&p11_kit), &[], &PinnedObjects::empty());
    let refusal = refusal_of(&alone, P11_KIT).expect("closure gap stays named");
    assert!(
        is_closure_awaiting_publication(&refusal.reason),
        "published-only, nothing published: {}",
        refusal.reason
    );
    assert_eq!(
        slots_of(&alone, 31),
        0,
        "a refused provider is no provider: no late-start prefix"
    );
    let later = alone.rebuild_from_sources(&[p11_kit, trust], &[], &PinnedObjects::empty());
    assert_eq!(
        slots_of(&later, 32),
        68,
        "the later backend is admitted in full"
    );
    assert_eq!(slots_of(&later, 31), 0, "the closure stays at zero");
}

/// The unpublished-closure gap states no demand: nothing is refused for
/// capacity, so the text never claims slots are short. The `--module`
/// remedy is still named (with its narrowing effect): naming grants
/// the remote-client prefix.
#[test]
fn unpublished_closure_gap_states_no_capacity_demand() {
    let p11_kit = provider_with_tables(31, P11_KIT, 64, 103, false);
    let first = scoped_plan(std::slice::from_ref(&p11_kit), AdmissionScope::Named);
    let gap = refusal_of(&first, P11_KIT).expect("closure gap named");
    assert!(
        is_closure_awaiting_publication(&gap.reason),
        "{}",
        gap.reason
    );
    assert!(is_closure_array_refusal(&gap.reason), "{}", gap.reason);
    assert!(
        !gap.reason.contains("more;") && !gap.reason.contains("are available"),
        "no capacity demand: {}",
        gap.reason
    );
    assert!(
        gap.reason.contains(
            "naming it with --module <path> attaches its leading-templates prefix but \
                 narrows discovery to the named modules"
        ),
        "--module only with its narrowing effect: {}",
        gap.reason
    );
    // Beside refused providers the closure is still published-only:
    // awaiting publication, never a capacity refusal.
    let filler = provider_with_tables(50, "/opt/filler.so", 1, MAX_SLOTS as usize - 135, true);
    let trust = provider_with_tables(32, TRUST, 1, 68, false);
    let crowded = provider_with_tables(33, SOFTHSM, 1, 68, false);
    let named = scoped_plan(&[filler, trust, crowded, p11_kit], AdmissionScope::Named);
    let refused = refusal_of(&named, P11_KIT).expect("closure gap reported");
    assert!(
        is_closure_awaiting_publication(&refused.reason),
        "{}",
        refused.reason
    );
}

/// The typed refusal kind survives a reason rewording: renaming every
/// gap's display text does not change the awaiting decision. The kind is
/// set at merge time, never re-derived.
#[test]
fn refusal_kind_survives_a_reason_rewording() {
    let p11_kit = provider_with_tables(31, P11_KIT, 64, 103, false);
    let mut first = scoped_plan(std::slice::from_ref(&p11_kit), AdmissionScope::Named);
    assert_eq!(first.modules_skipped.len(), 1);
    assert!(first.object_awaits_publication(PinnedObjectId(31)));
    for skipped in &mut first.modules_skipped {
        skipped.reason = "a reworded gap that names no rule".to_string();
    }
    for (_, skipped, _) in &mut first.refused_module_objects {
        skipped.reason = "a reworded gap that names no rule".to_string();
    }
    assert!(first.object_awaits_publication(PinnedObjectId(31)));
    // The rewording defeats the text oracle, so the decisions above
    // cannot be reading the wording.
    assert!(
        !is_closure_awaiting_publication(&first.modules_skipped[0].reason),
        "rewording must defeat the text oracle"
    );
}

/// Every merge record carries its typed kind: awaiting-publication,
/// whole, closure prefix, provider prefix, and growth omission.
#[test]
fn refusal_kind_pins_every_merge_record() {
    let kind_of = |plan: &AttachPlan, object: u32| {
        plan.refused_modules_typed()
            .find(|(o, _, _)| o.0 == object)
            .map(|(_, _, kind)| kind)
    };
    // Awaiting: an unnamed closure alone.
    let lone = provider_with_tables(31, P11_KIT, 64, 103, false);
    let awaiting = scoped_plan(std::slice::from_ref(&lone), AdmissionScope::Named);
    assert_eq!(
        kind_of(&awaiting, 31),
        Some(RefusalKind::AwaitingPublication)
    );
    // Whole: a named closure whose prefix a refused provider blocks,
    // beside that provider's own whole refusal.
    let big = provider_with_tables(32, "/opt/big.so", 1, MAX_SLOTS as usize + 88, false);
    let mut blocked = provider_with_tables(31, P11_KIT, 64, 103, false);
    blocked.scanned.module_hint = Some(std::path::PathBuf::from(P11_KIT));
    let empty = scoped_plan(&[], AdmissionScope::Named);
    let whole = empty.rebuild_from_sources(&[big, blocked], &[], &PinnedObjects::empty());
    assert_eq!(kind_of(&whole, 32), Some(RefusalKind::CapacityWhole));
    assert_eq!(kind_of(&whole, 31), Some(RefusalKind::CapacityWhole));
    // Closure prefix: a named closure alone.
    let mut named = provider_with_tables(31, P11_KIT, 64, 103, false);
    named.scanned.module_hint = Some(std::path::PathBuf::from(P11_KIT));
    let prefix = scoped_plan(std::slice::from_ref(&named), AdmissionScope::Named);
    assert_eq!(
        slots_of(&prefix, 31),
        named_closure_prefix_tables() * 103,
        "the named prefix attaches"
    );
    assert_eq!(kind_of(&prefix, 31), Some(RefusalKind::ClosurePrefix));
    // Provider prefix: a crowded shared-scope corroborated provider.
    // Small-first decides the filler before the mixed module, so the
    // filler stays small and the mixed demand stays big.
    let filler = provider_with_tables(51, "/opt/filler.so", 1, 150, true);
    let mut mixed = provider_with_tables(52, "/opt/mixed.so", 3, 700, false);
    mixed.scanned.tables[0].live_return = true;
    let shared = scoped_plan(&[filler, mixed], AdmissionScope::Shared);
    assert_eq!(kind_of(&shared, 52), Some(RefusalKind::ProviderPrefix));
    // Growth omission: a changed provider whose growth does not fit.
    let existing = PinnedObjectId(10);
    let (plan, _) = grown_provider(existing, "/proc/self/fd/10", MAX_SLOTS - 1, 0);
    let still_listed = MAX_SLOTS - 11;
    let changed = scanned_with(
        scanned_key(existing),
        "/proc/self/fd/10",
        (0..still_listed)
            .map(|index| u64::from(index) * 8)
            .chain([u64::from(MAX_SLOTS) * 8, u64::from(MAX_SLOTS + 1) * 8]),
    );
    let rebuilt = plan.rebuild_from_sources(&[changed], &[], &PinnedObjects::empty());
    assert_eq!(kind_of(&rebuilt, 10), Some(RefusalKind::GrowthOmission));
}

/// The Detailed closure note states the Route A rule: published tables
/// attach, and only an operator-named layer keeps a prefix. The retired
/// first-plan prefix rule is gone from user output.
#[test]
fn detailed_closure_note_states_published_only_without_the_first_plan_prefix() {
    let p11_kit = provider_with_tables(31, P11_KIT, 64, 103, false);
    let first = scoped_plan(std::slice::from_ref(&p11_kit), AdmissionScope::Named);
    let gap = refusal_of(&first, P11_KIT).expect("closure gap named");
    assert!(
        is_closure_awaiting_publication(&gap.reason),
        "{}",
        gap.reason
    );
    assert!(
        gap.reason
            .contains("as a prefix when named by the operator"),
        "the note states the named exception without the retired first-plan rule: {}",
        gap.reason
    );
    assert!(
        !gap.reason.contains("beside a provider"),
        "the retired first-plan prefix rule is gone from user output: {}",
        gap.reason
    );
}

/// The whole-policy closure note states whole admission: no prefix
/// exists under Inventory/Counters/broad, so none is claimed.
#[test]
fn whole_policy_closure_note_states_whole_admission() {
    let closure = provider_with_tables(92, "/opt/heuristic.so", 64, 103, false);
    let inventory = build_from_test_sources_with_policy(
        std::slice::from_ref(&closure),
        &[],
        inventory_policy(100),
    );
    assert_eq!(inventory.modules_skipped.len(), 1);
    let refusal = &inventory.modules_skipped[0];
    assert!(
        refusal
            .reason
            .contains("admitted whole under this capture policy"),
        "the whole-policy note states whole admission: {}",
        refusal.reason
    );
    assert!(
        !refusal.reason.contains("as a prefix"),
        "no prefix exists under whole admission: {}",
        refusal.reason
    );
}

/// Named exception ordering: a named closure admitted in an earlier
/// pass (309 held) crowds a named two-table provider arriving later:
/// its first table attaches, the second spills (known cost of the
/// remote-client exception, disclosed by the prefix partial).
#[test]
fn named_prefix_from_an_earlier_pass_crowds_a_later_named_provider() {
    let mut closure = provider_with_tables(31, P11_KIT, 64, 103, false);
    closure.scanned.module_hint = Some(std::path::PathBuf::from(P11_KIT));
    // One later table fits beside the held prefix, the second spills.
    let late_entries = MAX_SLOTS as usize - named_closure_prefix_tables() * 103 - 50;
    let mut later = provider_with_tables(32, "/opt/late.so", 2, late_entries, false);
    later.scanned.module_hint = Some(std::path::PathBuf::from("/opt/late.so"));
    let first = scoped_plan(std::slice::from_ref(&closure), AdmissionScope::Named);
    let tables = named_closure_prefix_tables();
    assert_eq!(slots_of(&first, 31), tables * 103, "named prefix immediate");
    assert_eq!(first.uncorroborated_candidates, 64 - tables as u64);
    let rebuilt = first.rebuild_from_sources(&[closure, later], &[], &PinnedObjects::empty());
    assert_eq!(slots_of(&rebuilt, 32), late_entries, "first table attaches");
    assert_eq!(rebuilt.uncorroborated_candidates, 65 - tables as u64);
    assert!(refusal_of(&rebuilt, "/opt/late.so").is_none());
    assert_eq!(slots_of(&rebuilt, 31), tables * 103, "held prefix kept");
}

/// Late-start twin (`--pid` on a running process): the closure and
/// providers are all mapped before the first plan. Providers admit
/// whole; the Detailed closure attaches only published tables.
#[test]
fn late_start_first_plan_keeps_closure_published_only_after_providers() {
    let p11_kit = provider_with_tables(31, P11_KIT, 64, 103, false);
    let trust = provider_with_tables(32, TRUST, 1, 68, false);
    let softhsm = provider_with_tables(33, SOFTHSM, 1, 68, false);
    let mixed = [p11_kit, trust, softhsm];
    let first = scoped_plan(&mixed, AdmissionScope::Named);
    assert_eq!(slots_of(&first, 32), 68, "trust admitted");
    assert_eq!(slots_of(&first, 33), 68, "softhsm admitted");
    assert_eq!(
        slots_of(&first, 31),
        0,
        "late-start closure published-only after providers"
    );
    let refusal = refusal_of(&first, P11_KIT).expect("gap reported");
    assert!(
        is_closure_awaiting_publication(&refusal.reason),
        "{}",
        refusal.reason
    );
}

/// Route A twin: the shared-scope Detailed closure holds no slots,
/// so a later corroborated provider fits beside it.
#[test]
fn shared_scope_published_only_closure_leaves_room_for_later_provider() {
    let p11_kit = provider_with_tables(31, P11_KIT, 64, 103, false);
    let trust = provider_with_tables(32, TRUST, 1, 68, false);
    let softhsm = provider_with_tables(33, SOFTHSM, 1, 68, false);
    let opensc = provider_with_tables(34, OPENSC, 1, 104, true);
    let mixed = [p11_kit.clone(), trust.clone(), softhsm.clone()];
    // Default stops 2 tables short of the reserve, wide stops at K4.
    let tables = if cfg!(feature = "wide-detailed-2112") {
        4
    } else {
        2
    };
    let first = scoped_plan(&mixed, AdmissionScope::Shared);
    let settled = first.rebuild_from_sources(&mixed, &[], &PinnedObjects::empty());
    assert_eq!(
        slots_of(&settled, 31),
        0,
        "shared closure published-only ({tables} tables unused)"
    );
    let later = settled.rebuild_from_sources(
        &[p11_kit, trust, softhsm, opensc],
        &[],
        &PinnedObjects::empty(),
    );
    assert_eq!(
        slots_of(&later, 34),
        104,
        "later corroborated provider fits in shared scope"
    );
    assert_eq!(slots_of(&later, 31), 0, "still published-only");
    let gap = refusal_of(&later, P11_KIT).expect("gap reported");
    assert!(
        is_closure_awaiting_publication(&gap.reason),
        "{}",
        gap.reason
    );
}

/// PA-5 C1 published-tables-only twin: a mid-capture closure admits only
/// its publication-authorized tables, never the heuristic prefix.
#[test]
fn mid_capture_closure_admits_only_its_published_tables() {
    let mut closure = provider_with_tables(31, P11_KIT, 65, 68, false);
    closure.scanned.tables[64].live_return = true;
    let empty = scoped_plan(&[], AdmissionScope::Named);
    let first =
        empty.rebuild_from_sources(std::slice::from_ref(&closure), &[], &PinnedObjects::empty());
    assert_eq!(
        slots_of(&first, 31),
        68,
        "only the published table attaches, no heuristic prefix"
    );
    assert!(
        refusal_of(&first, P11_KIT).is_none(),
        "published-only admission carries no prefix record: {:?}",
        first.modules_skipped
    );
    assert_eq!(
        first.uncorroborated_candidates, 64,
        "the 64 heuristic templates spill as evidence"
    );
}

/// M6 twin: an unnamed mid-capture closure refused whole names `--module`
/// as the way to get the prefix, in every arrival order. Still
/// recognized as a closure refusal, so the terminal report keeps its
/// forwarding hint.
#[test]
fn unnamed_mid_capture_closure_refusal_names_module_remedy() {
    let closure = provider_with_tables(31, P11_KIT, 64, 103, false);
    let empty = scoped_plan(&[], AdmissionScope::Named);
    let first =
        empty.rebuild_from_sources(std::slice::from_ref(&closure), &[], &PinnedObjects::empty());
    assert_eq!(slots_of(&first, 31), 0, "no prefix, no published tables");
    let refusal = refusal_of(&first, P11_KIT).expect("gap recorded");
    assert!(
        refusal.reason.contains("--module"),
        "names the prefix remedy: {}",
        refusal.reason
    );
    assert!(
        refusal.reason.contains("in a detailed capture"),
        "published-only in every arrival order: {}",
        refusal.reason
    );
    assert!(
        is_closure_awaiting_publication(&refusal.reason),
        "awaiting publication: {}",
        refusal.reason
    );
}

/// M6 guard: a named closure refused whole (its prefix blocked by a
/// refused provider ahead of it) carries no `--module` remedy — the
/// operator already named it.
#[test]
fn named_closure_refused_whole_carries_no_module_remedy() {
    let big = provider_with_tables(32, "/opt/big.so", 1, MAX_SLOTS as usize + 88, false);
    let mut closure = provider_with_tables(31, P11_KIT, 64, 103, false);
    closure.scanned.module_hint = Some(std::path::PathBuf::from(P11_KIT));
    let empty = scoped_plan(&[], AdmissionScope::Named);
    let rebuilt = empty.rebuild_from_sources(&[big, closure], &[], &PinnedObjects::empty());
    assert_eq!(slots_of(&rebuilt, 32), 0, "oversized provider refused");
    assert_eq!(slots_of(&rebuilt, 31), 0, "prefix blocked behind the loss");
    let refusal = refusal_of(&rebuilt, P11_KIT).expect("whole refusal recorded");
    assert!(
        !refusal.reason.contains("--module"),
        "no remedy for an already-named closure: {}",
        refusal.reason
    );
    assert!(
        is_closure_array_refusal(&refusal.reason),
        "still recognized as a closure refusal: {}",
        refusal.reason
    );
}

/// Route A: a mid-capture closure whose opened file matched a
/// `--module` path still attaches only published tables.
#[test]
fn mid_capture_closure_named_by_module_gets_prefix() {
    let mut closure = provider_with_tables(31, P11_KIT, 64, 103, false);
    closure.scanned.module_hint = Some(std::path::PathBuf::from(P11_KIT));
    let empty = scoped_plan(&[], AdmissionScope::Named);
    let first =
        empty.rebuild_from_sources(std::slice::from_ref(&closure), &[], &PinnedObjects::empty());
    let tables = named_closure_prefix_tables();
    assert_eq!(
        slots_of(&first, 31),
        tables * 103,
        "the named mid-capture prefix"
    );
    let partial = refusal_of(&first, P11_KIT).expect("prefix partial reported");
    assert!(
        partial
            .reason
            .contains(&format!("{tables} of 64 template tables attached")),
        "{}",
        partial.reason
    );
}

/// Several `--module` paths: the named non-closure module is
/// admitted first and in full; the named closure takes its
/// reserve-capped prefix in the remaining budget — either order.
#[test]
fn two_module_paths_admit_provider_first_then_closure_prefix() {
    for order in ["closure-first", "provider-first"] {
        let mut closure = provider_with_tables(31, P11_KIT, 64, 103, false);
        closure.scanned.module_hint = Some(std::path::PathBuf::from(P11_KIT));
        let mut provider = provider_with_tables(33, SOFTHSM, 1, 68, false);
        provider.scanned.module_hint = Some(std::path::PathBuf::from(SOFTHSM));
        let input = if order == "closure-first" {
            vec![closure, provider]
        } else {
            vec![provider, closure]
        };
        let empty = scoped_plan(&[], AdmissionScope::Named);
        let settled = empty.rebuild_from_sources(&input, &[], &PinnedObjects::empty());
        let tables = named_closure_prefix_tables();
        assert_eq!(
            slots_of(&settled, 33),
            68,
            "the named provider is admitted in full: {order}"
        );
        assert_eq!(
            slots_of(&settled, 31),
            tables * 103,
            "the named closure prefixes after the provider: {order}"
        );
        assert!(
            refusal_of(&settled, SOFTHSM).is_none(),
            "the provider carries no refusal: {:?}",
            settled.modules_skipped
        );
        let partial = refusal_of(&settled, P11_KIT).expect("prefix partial reported");
        assert!(
            partial
                .reason
                .contains(&format!("{tables} of 64 template tables attached")),
            "{}",
            partial.reason
        );
    }
}

/// The stop-time owned copy preserves the operator-named signal
/// (copy fidelity — the removal-only cursor never re-admits), and a
/// later rebuild over settled providers applies published-only to
/// named and unnamed Detailed closures alike. Generic object
/// identity only — no provider names, offsets or symbols.
#[test]
fn stop_time_copy_preserves_the_signal_that_rebuild_applies() {
    let provider = provider_with_tables(33, SOFTHSM, 1, 68, false);
    let mut named = provider_with_tables(31, P11_KIT, 64, 103, false);
    named.scanned.module_hint = Some(std::path::PathBuf::from(P11_KIT));
    let unnamed = provider_with_tables(31, P11_KIT, 64, 103, false);
    // The stop-time owned copy keeps the scan-time signal.
    assert!(
        own_piece(lower_scanned(&named)).module_named,
        "the stop-time copy keeps the operator-named signal"
    );
    assert!(
        !own_piece(lower_scanned(&unnamed)).module_named,
        "an unnamed closure stays unnamed through the stop-time copy"
    );
    // Providers settled in the first plan; the closure arrives later.
    let settled = scoped_plan(std::slice::from_ref(&provider), AdmissionScope::Named);
    assert_eq!(slots_of(&settled, 33), 68, "the provider settles whole");
    // Named: the reserve-capped prefix after the provider.
    let rebuilt =
        settled.rebuild_from_sources(&[provider.clone(), named], &[], &PinnedObjects::empty());
    let tables = named_closure_prefix_tables();
    assert_eq!(slots_of(&rebuilt, 33), 68, "the provider stays whole");
    assert_eq!(
        slots_of(&rebuilt, 31),
        tables * 103,
        "the named closure takes its prefix in the later rebuild"
    );
    let partial = refusal_of(&rebuilt, P11_KIT).expect("prefix partial reported");
    assert!(
        partial
            .reason
            .contains(&format!("{tables} of 64 template tables attached")),
        "{}",
        partial.reason
    );
    // Unnamed: C1 published-only, never the prefix.
    let mut lone = provider_with_tables(31, P11_KIT, 65, 68, false);
    lone.scanned.tables[64].live_return = true;
    assert!(
        !own_piece(lower_scanned(&lone)).module_named,
        "the C1 closure stays unnamed through the stop-time copy"
    );
    let settled = scoped_plan(std::slice::from_ref(&provider), AdmissionScope::Named);
    let rebuilt = settled.rebuild_from_sources(&[provider, lone], &[], &PinnedObjects::empty());
    assert_eq!(
        slots_of(&rebuilt, 31),
        68,
        "only the published table attaches, no heuristic prefix"
    );
    assert!(
        refusal_of(&rebuilt, P11_KIT).is_none(),
        "published-only admission carries no prefix record: {:?}",
        rebuilt.modules_skipped
    );
    assert_eq!(
        rebuilt.uncorroborated_candidates, 64,
        "the 64 heuristic templates spill as evidence"
    );
}

/// PA-5 I4 twin (reviewer's panic probe): an empty-target leading table
/// (all entries unpinned) with nothing published. Route A admits
/// nothing and must record the whole refusal instead of panicking or
/// emitting a "0 of M" partial.
#[test]
fn empty_leading_table_with_nothing_published_falls_through_to_whole_refusal() {
    let filler = provider_with_tables(50, "/opt/filler.so", 1, 300, true);
    let mut closure = provider_with_tables(31, P11_KIT, 64, 100, false);
    let moved: Vec<Skipped> = closure.scanned.tables[0]
        .entries
        .iter()
        .map(|_| Skipped {
            subject: P11_KIT.to_string(),
            reason: "entry target not pinned".to_string(),
        })
        .collect();
    closure.scanned.tables[0].entries.clear();
    closure.scanned.tables[0].unpinned = moved;
    closure.entry_objects[0].clear();
    closure.forward_verified[0].clear();
    let first = scoped_plan(&[filler.clone(), closure.clone()], AdmissionScope::Named);
    let settled = first.rebuild_from_sources(&[filler, closure], &[], &PinnedObjects::empty());
    assert!(
        !settled
            .modules_skipped
            .iter()
            .any(|s| s.reason.starts_with("0 of ")),
        "never a zero partial: {:?}",
        settled.modules_skipped
    );
    // Late-start closure (in the first plan) with no admitted tables:
    // the whole refusal, not a prefix.
    let refusal = refusal_of(&settled, P11_KIT).expect("whole refusal recorded");
    assert!(
        is_closure_array_refusal(&refusal.reason),
        "falls through to the whole refusal: {}",
        refusal.reason
    );
}

/// Churn twin: shared scope, the last process mapping the closure
/// exits (empty input) and another starts (mixed input again). The
/// Detailed closure holds no slots across the churn.
#[test]
fn shared_scope_closure_churn_holds_published_only() {
    let p11_kit = provider_with_tables(31, P11_KIT, 64, 103, false);
    let trust = provider_with_tables(32, TRUST, 1, 68, true);
    let mixed = [p11_kit.clone(), trust.clone()];
    // Default stops 3 tables short of the reserve, wide stops at K4.
    let tables = if cfg!(feature = "wide-detailed-2112") {
        4
    } else {
        3
    };
    let mut plan = scoped_plan(&mixed, AdmissionScope::Shared);
    plan = plan.rebuild_from_sources(&mixed, &[], &PinnedObjects::empty());
    let settled = plan.slots.len();
    assert_eq!(
        slots_of(&plan, 31),
        0,
        "published-only beside the backend ({tables} tables unused)"
    );
    for _ in 1..=3 {
        plan = plan.rebuild_from_sources(&[], &[], &PinnedObjects::empty());
        plan = plan.rebuild_from_sources(&mixed, &[], &PinnedObjects::empty());
        plan = plan.rebuild_from_sources(&mixed, &[], &PinnedObjects::empty());
    }
    assert_eq!(
        slots_of(&plan, 31),
        0,
        "churned closure stays published-only in shared scope"
    );
    assert_eq!(
        plan.slots.len(),
        settled,
        "churn spends no fresh slots: settled {settled}, now {}",
        plan.slots.len()
    );
}

#[test]
fn plan_token_poison_is_refused_by_the_fence() {
    use crate::discovery::identity::{GraphRefusal, GraphStep};
    use crate::semantics_edge::resources::SemanticResourcePool;

    let retained = scanned_with(TEST_OBJECT, "/retained.so", [0x10]);
    let retired_key = ObjectKey {
        device: Device { major: 8, minor: 1 },
        inode: 43,
    };
    let retired = scanned_with(retired_key, "/retired.so", [0x20]);
    let old = build_from_reconciled_modules(&[retained.clone(), retired]);
    assert_eq!(old.slots.len(), 2);
    let surviving = [retained];
    let pins = PinnedObjects::empty();
    let mut stable = |object: PinnedObjectId| Some(ModuleId(object.0));
    let pool = SemanticResourcePool::default();
    let reserve = pool.reserver();

    // Mid-stream poison trips the fence on the next credit.
    let mut poisoned = old.clone();
    let mut cursor = ConservativePlanCursor::new();
    let sources = ConservativePlanSources::new(&surviving, &[], &pins, false);
    let first = poisoned
        .poll_conservative_rebuild(sources, &mut stable, &mut cursor, &reserve, 1)
        .unwrap();
    assert_eq!(first, GraphStep::Advanced);
    poisoned.poison_token_for_test();
    let sources = ConservativePlanSources::new(&surviving, &[], &pins, false);
    let err = poisoned
        .poll_conservative_rebuild(sources, &mut stable, &mut cursor, &reserve, 1)
        .unwrap_err();
    assert!(matches!(err, GraphRefusal::SourceChanged));

    // A pre-poisoned plan is refused at the first credit, before measuring.
    let mut poisoned = old.clone();
    poisoned.poison_token_for_test();
    let mut cursor = ConservativePlanCursor::new();
    let sources = ConservativePlanSources::new(&surviving, &[], &pins, false);
    let err = poisoned
        .poll_conservative_rebuild(sources, &mut stable, &mut cursor, &reserve, 1)
        .unwrap_err();
    assert!(matches!(err, GraphRefusal::SourceChanged));
    assert!(cursor.plan().is_none());
    assert!(cursor.required_bytes().is_none());
}

#[test]
fn plan_tree_bound_covers_std_btree_allocations() {
    fn tight_nodes(entries: usize) -> usize {
        if entries == 0 {
            0
        } else {
            1 + (entries - 1) / 5
        }
    }
    fn expected_bytes<K, V>(entries: usize) -> usize {
        fn align8(bytes: usize) -> usize {
            (bytes + 7) & !7
        }
        let node = 16
            + align8(std::mem::size_of::<K>() * 11)
            + align8(std::mem::size_of::<V>() * 11)
            + 12 * 8
            + crate::semantics_edge::resources::OWNED_ALLOCATION_PADDING;
        tight_nodes(entries) * node
    }
    fn ascending(n: usize) -> Vec<u64> {
        (0..n as u64).collect()
    }
    fn descending(n: usize) -> Vec<u64> {
        (0..n as u64).rev().collect()
    }
    fn xorshifted(n: usize) -> Vec<u64> {
        let mut keys: Vec<u64> = (0..n as u64).collect();
        let mut state = 0x9E3779B97F4A7C15u64;
        for i in (1..n).rev() {
            state ^= state >> 12;
            state ^= state << 25;
            state ^= state >> 27;
            let j = (state.wrapping_mul(0x2545F4914F6CDD1D) >> 32) as usize % (i + 1);
            keys.swap(i, j);
        }
        keys
    }
    fn check_cover<K: Ord, V>(
        entries: usize,
        order: &[u64],
        mut key: impl FnMut(u64) -> K,
        mut value: impl FnMut(u64) -> V,
    ) {
        let bound = plan_tree_bytes::<K, V>(entries).expect("tight bound fits");
        assert_eq!(
            bound,
            expected_bytes::<K, V>(entries),
            "tight node count for {entries} entries"
        );
        let (map, peak) = crate::test_alloc::requested_peak_during(|| {
            let mut map = std::collections::BTreeMap::new();
            for k in order {
                map.insert(key(*k), value(*k));
            }
            map
        });
        assert_eq!(map.len(), entries, "all test keys inserted");
        assert!(!peak.incomplete, "allocation probe stayed complete");
        assert_eq!(peak.failed_requests, 0, "no failed test allocations");
        if entries == 0 {
            assert_eq!(peak.live_blocks, 0, "empty map allocates nothing");
        } else {
            assert!(peak.live_blocks > 0, "nonempty map retains nodes");
            assert!(peak.peak_bytes > 0, "nonempty map requests bytes");
        }
        let need = peak
            .peak_bytes
            .max(peak.live_bytes)
            .max(peak.realloc_overlap_bytes);
        assert!(
            bound >= need,
            "bound {bound} covers heap {need} for {entries} entries"
        );
        drop(map);
    }
    fn check_half_removed<K: Ord, V>(
        entries: usize,
        mut key: impl FnMut(u64) -> K,
        mut value: impl FnMut(u64) -> V,
    ) {
        let remaining = entries / 2;
        let full = plan_tree_bytes::<K, V>(entries).expect("tight bound fits");
        assert_eq!(
            full,
            expected_bytes::<K, V>(entries),
            "tight node count for {entries} entries"
        );
        let rest = plan_tree_bytes::<K, V>(remaining).expect("tight bound fits");
        assert_eq!(
            rest,
            expected_bytes::<K, V>(remaining),
            "tight node count for {remaining} entries"
        );
        let (map, peak) = crate::test_alloc::requested_peak_during(|| {
            let mut map = std::collections::BTreeMap::new();
            for k in 0..entries as u64 {
                map.insert(key(k), value(k));
            }
            for k in (0..entries as u64).filter(|k| k % 2 == 0) {
                map.remove(&key(k));
            }
            map
        });
        assert_eq!(map.len(), remaining, "half the test keys removed");
        assert!(!peak.incomplete, "allocation probe stayed complete");
        assert_eq!(peak.failed_requests, 0, "no failed test allocations");
        assert!(
            full >= peak.peak_bytes.max(peak.realloc_overlap_bytes),
            "full bound {full} covers insertion peak {}",
            peak.peak_bytes.max(peak.realloc_overlap_bytes),
        );
        assert!(
            rest >= peak.live_bytes,
            "remaining bound {rest} covers live {}",
            peak.live_bytes,
        );
        drop(map);
    }
    for entries in [0, 1, 5, 11, 12, 64, 4096] {
        for order in [ascending(entries), descending(entries), xorshifted(entries)] {
            check_cover::<u64, u64>(entries, &order, |k| k, |k| k.wrapping_mul(3));
            check_cover::<u64, ()>(entries, &order, |k| k, |_| ());
            check_cover::<u64, [u64; 16]>(entries, &order, |k| k, |k| [k; 16]);
            check_cover::<[u64; 4], [u64; 4]>(entries, &order, |k| [k, 0, 1, 2], |k| [k; 4]);
        }
        if entries >= 2 {
            check_half_removed::<u64, u64>(entries, |k| k, |k| k);
            check_half_removed::<u64, ()>(entries, |k| k, |_| ());
            check_half_removed::<u64, [u64; 16]>(entries, |k| k, |k| [k; 16]);
            check_half_removed::<[u64; 4], [u64; 4]>(entries, |k| [k, 0, 1, 2], |k| [k; 4]);
        }
    }
    #[repr(align(16))]
    struct OverAligned;
    assert!(
        matches!(
            plan_tree_bytes::<OverAligned, u64>(1),
            Err(crate::discovery::identity::GraphRefusal::Overflow)
        ),
        "over-aligned keys refuse"
    );
    assert!(
        matches!(
            plan_tree_bytes::<u64, OverAligned>(1),
            Err(crate::discovery::identity::GraphRefusal::Overflow)
        ),
        "over-aligned values refuse"
    );
    assert!(
        plan_tree_bytes::<u64, u64>(usize::MAX).is_err(),
        "huge maps refuse instead of wrapping"
    );
}
