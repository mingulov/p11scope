//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach/journal.rs

use super::{
    JournalSpec, PROGRAMS, check_journal_build, checked_journal_flavor,
    journal_class_for_descriptor, journal_expected_programs, journal_flavor_from_parsed,
    journal_object, publish_journal_classes,
};
use p11scope_ebpf_common::MAX_DESCRIPTORS;

/// The production mapping follows the frozen classifier: descriptor 0
/// and out-of-range stay 0, and the configured census matches the
/// proof-pinned `[0, 19, 79, 6]`. Zero marks exactly the unconfigured
/// slots, never a misclassified gap. The modeled count rose from 76
/// when the KEM pair (ordinals 92/93, packet 6.07c) and C_Initialize
/// (ordinal 0, lifecycle eras) moved from negative-only to modeled.
#[test]
fn journal_class_values_follow_the_frozen_classifier() {
    assert_eq!(journal_class_for_descriptor(0), 0);
    for descriptor in [MAX_DESCRIPTORS, MAX_DESCRIPTORS + 1, u32::MAX] {
        assert_eq!(journal_class_for_descriptor(descriptor), 0);
    }
    let mut counts = [0usize; 4];
    for descriptor in 1..MAX_DESCRIPTORS {
        let class = journal_class_for_descriptor(descriptor);
        counts[class as usize] += 1;
    }
    assert_eq!(counts, [0, 19, 79, 6]);
    for descriptor in 0..MAX_DESCRIPTORS {
        assert_eq!(
            journal_class_for_descriptor(descriptor) == 0,
            descriptor == 0,
            "descriptor {descriptor}"
        );
    }
}

/// Healthy fill twin: all 105 slots written from the classifier with
/// exact readback, over garbage initial contents.
#[test]
fn journal_fill_writes_all_105_with_exact_readback() {
    let mut state = vec![u32::MAX; MAX_DESCRIPTORS as usize];
    publish_journal_classes(
        &mut state,
        |state, index, value| {
            state[index as usize] = value;
            Ok(())
        },
        |state| Ok(state.clone()),
    )
    .unwrap();
    let expected: Vec<u32> = (0..MAX_DESCRIPTORS)
        .map(journal_class_for_descriptor)
        .collect();
    assert_eq!(state.len(), MAX_DESCRIPTORS as usize);
    assert_eq!(state, expected);
}

/// Drift twin: a readback that differs in one slot refuses naming the
/// map, at the first, a middle, and the last slot.
#[test]
fn journal_fill_refuses_readback_drift() {
    for slot in [0, 57, MAX_DESCRIPTORS - 1] {
        let mut state = vec![0u32; MAX_DESCRIPTORS as usize];
        let error = publish_journal_classes(
            &mut state,
            |state, index, value| {
                state[index as usize] = value;
                Ok(())
            },
            |state| {
                let mut drifted = state.clone();
                drifted[slot as usize] = drifted[slot as usize].wrapping_add(1);
                Ok(drifted)
            },
        )
        .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("JOURNAL_CLASSES exact readback differs from the frozen classifier"),
            "slot {slot}: {error}"
        );
    }
}

/// Build-gate twins: omitted builds refuse with the finite reason, the
/// emitted pair admits, and the embedded static matches the selection.
#[test]
fn journal_build_gate_reports_unbuilt_production_object() {
    for (enabled, outputs) in [
        ("0", ""),
        ("0", "journal-v1"),
        ("", ""),
        ("2", "journal-v1"),
    ] {
        let error = check_journal_build(enabled, outputs).unwrap_err();
        assert!(
            error.contains("journal-pair-unavailable-in-build"),
            "{enabled:?}/{outputs:?}: {error}"
        );
    }
    let error = check_journal_build("1", "").unwrap_err();
    assert!(
        error.contains("journal-pair-unavailable-in-build") && error.contains("not emitted"),
        "{error}"
    );
    check_journal_build("1", "journal-v1").unwrap();
    if env!("P11SCOPE_JOURNAL_ENABLED") == "1" {
        assert_eq!(env!("P11SCOPE_JOURNAL_OUTPUTS"), "journal-v1");
        assert!(!journal_object().is_empty());
    } else {
        assert_eq!(env!("P11SCOPE_JOURNAL_ENABLED"), "0");
        assert_eq!(env!("P11SCOPE_JOURNAL_OUTPUTS"), "");
        assert!(journal_object().is_empty());
    }
}

/// R-a: without a built production object the spec refuses before any
/// parse, load or fill; with one it resolves nonempty bytes.
#[test]
fn journal_spec_prepare_reports_unbuilt_before_any_work() {
    if env!("P11SCOPE_JOURNAL_ENABLED") == "1" {
        let prepared = JournalSpec { key_sizes: false }.prepare().unwrap();
        assert!(!prepared.object.is_empty());
    } else {
        let error = JournalSpec { key_sizes: false }.prepare().unwrap_err();
        assert!(
            format!("{error:#}").contains("journal-pair-unavailable-in-build"),
            "{error:#}"
        );
    }
}

/// R-b: corrupt and empty bytes refuse naming the journal flavor.
#[test]
fn journal_flavor_refuses_corrupt_production_bytes() {
    for bytes in [b"not an ELF object".as_slice(), b""] {
        let error = checked_journal_flavor(bytes).unwrap_err();
        let text = format!("{error:#}");
        assert!(
            text.contains("cannot determine journal BPF object flavor"),
            "{text}"
        );
        assert!(text.contains("stale or mismatched"), "{text}");
    }
}

/// R-c without a journal build: ordinary bytes miss both roots by name,
/// and planting one root leaves exactly the other missing.
#[test]
fn journal_flavor_refuses_pair_missing_from_inventory() {
    let error = checked_journal_flavor(crate::EBPF_OBJECT).unwrap_err();
    let text = format!("{error:#}");
    assert!(text.contains("missing journal roots"), "{text}");
    assert!(text.contains("p11_entry_journal"), "{text}");
    assert!(text.contains("p11_return_journal"), "{text}");
    let mut one = aya_obj::Object::parse(crate::EBPF_OBJECT).expect("ordinary bytes parse");
    let program = one
        .programs
        .values()
        .next()
        .expect("ordinary bytes carry programs")
        .clone();
    one.programs
        .insert("p11_entry_journal".to_string(), program);
    let error = journal_flavor_from_parsed(&one).unwrap_err();
    let text = format!("{error:#}");
    assert!(
        text.contains("missing journal roots p11_return_journal"),
        "{text}"
    );
}

/// Production-bytes twins: the real journal object is accepted, one
/// missing root is named either way, a planted ordinary root refuses as
/// mixed, and a removed or drifted journal map refuses. Omitted-object
/// builds assert the omission and skip.
#[test]
fn journal_flavor_accepts_production_bytes_and_refuses_partial_and_mixed() {
    if env!("P11SCOPE_JOURNAL_ENABLED") != "1" {
        assert_eq!(env!("P11SCOPE_JOURNAL_OUTPUTS"), "");
        return;
    }
    let bytes = journal_object();
    assert!(!bytes.is_empty());
    checked_journal_flavor(bytes).unwrap();
    for missing in PROGRAMS {
        let mut partial = aya_obj::Object::parse(bytes).expect("journal bytes parse");
        assert!(partial.programs.remove(missing).is_some());
        let error = journal_flavor_from_parsed(&partial).unwrap_err();
        let text = format!("{error:#}");
        assert!(text.contains("missing journal roots"), "{text}");
        assert!(text.contains(missing), "{text}");
    }
    let mut mixed = aya_obj::Object::parse(bytes).expect("journal bytes parse");
    let program = mixed
        .programs
        .values()
        .next()
        .expect("journal bytes carry programs")
        .clone();
    mixed.programs.insert("p11_entry".to_string(), program);
    let error = journal_flavor_from_parsed(&mixed).unwrap_err();
    let text = format!("{error:#}");
    assert!(text.contains("ordinary roots"), "{text}");
    assert!(text.contains("p11_entry"), "{text}");
    let mut unmapped = aya_obj::Object::parse(bytes).expect("journal bytes parse");
    assert!(unmapped.maps.remove("JOURNAL_CLASSES").is_some());
    let error = journal_flavor_from_parsed(&unmapped).unwrap_err();
    assert!(
        format!("{error:#}").contains("JOURNAL_CLASSES missing"),
        "{error:#}"
    );
    let mut drifted = aya_obj::Object::parse(bytes).expect("journal bytes parse");
    drifted
        .maps
        .get_mut("JOURNAL_CLASSES")
        .expect("journal maps carry JOURNAL_CLASSES")
        .set_value_size(8);
    let error = journal_flavor_from_parsed(&drifted).unwrap_err();
    let text = format!("{error:#}");
    assert!(text.contains("JOURNAL_CLASSES metadata"), "{text}");
    assert!(text.contains("differs from exact expected"), "{text}");
}

/// B2(c): the journal control row reads back as zero before any
/// link, like the Detailed row. Live map access stays out of
/// tests; the verdict below is pinned over pure values.
#[test]
fn journal_marker_control_zero_readback_accepts() {
    let control = p11scope_ebpf_common::JournalAdmissionControl::default();
    super::journal_marker_control_verdict(true, Some(control)).expect("zero readback accepts");
}

/// B2(c): a spent or latched journal control row before links
/// refuses the session instead of starting.
#[test]
fn journal_marker_control_moved_readback_refuses() {
    for control in [
        p11scope_ebpf_common::JournalAdmissionControl {
            spent: 1,
            failed: 0,
        },
        p11scope_ebpf_common::JournalAdmissionControl {
            spent: 0,
            failed: 1,
        },
        p11scope_ebpf_common::JournalAdmissionControl {
            spent: 3,
            failed: 5,
        },
    ] {
        let error = super::journal_marker_control_verdict(true, Some(control)).unwrap_err();
        assert!(
            format!("{error:#}").contains("moved before links"),
            "{control:?}: {error:#}"
        );
    }
}

/// B2(c): a journal object without the control row, or an
/// unreadable row, refuses instead of running blind.
#[test]
fn journal_marker_control_absent_row_refuses() {
    let error = super::journal_marker_control_verdict(false, None).unwrap_err();
    assert!(
        format!("{error:#}").contains("missing from the journal object"),
        "{error:#}"
    );
    let error = super::journal_marker_control_verdict(true, None).unwrap_err();
    assert!(
        format!("{error:#}").contains("no readback row"),
        "{error:#}"
    );
}

/// The journal load set is exactly ordinary Detailed with the pair
/// swapped: same size, journal pair in, ordinary pair out.
#[test]
fn journal_expected_programs_swap_the_pair() {
    let expected = super::super::expected_programs(false);
    let journal = journal_expected_programs();
    assert_eq!(journal.len(), expected.len());
    for name in PROGRAMS {
        assert!(journal.contains(name), "{name}");
    }
    for name in ["p11_entry", "p11_return"] {
        assert!(!journal.contains(name), "{name}");
    }
    let mut swapped: std::collections::BTreeSet<&str> = expected
        .into_iter()
        .filter(|name| *name != "p11_entry" && *name != "p11_return")
        .collect();
    swapped.extend(PROGRAMS);
    assert_eq!(journal, swapped);
}

// ------------------------------------------------------------------
// Length routing + opt-in selection (v0.8.0 keymeta Task 2, §8.6).
// ------------------------------------------------------------------

/// Non-interference snapshot (Task 2 pins, modifies nothing): the 11
/// length endpoints keep their classes (the 7 neutral calls stay
/// Neutral-modeled, Wrap/Unwrap/KEM stay descriptor-modeled) and
/// the 3 info endpoints stay proved-irrelevant. Any classification,
/// census or descriptor drift fails here first.
#[test]
fn journal_length_classes_snapshot_keymeta_task2() {
    use crate::semantics_objects::journal::{EndpointClass, endpoint_class, is_neutral_function};
    let neutral_length = [
        "C_Sign",
        "C_SignRecover",
        "C_SignFinal",
        "C_Verify",
        "C_VerifyFinal",
        "C_Encrypt",
        "C_Decrypt",
    ];
    for name in neutral_length {
        let function = crate::kinds::function_id(name).expect("catalog holds the length call");
        assert!(
            is_neutral_function(function),
            "{name} stays Neutral (no object protocol)"
        );
        assert_eq!(
            endpoint_class(function),
            Some(EndpointClass::ModeledAffecting),
            "{name} stays Neutral-modeled"
        );
        assert_eq!(
            super::journal_class_for_descriptor(function + 1),
            2,
            "{name}"
        );
    }
    for name in [
        "C_WrapKey",
        "C_UnwrapKey",
        "C_EncapsulateKey",
        "C_DecapsulateKey",
    ] {
        let function = crate::kinds::function_id(name).expect("catalog holds the length call");
        assert!(
            !is_neutral_function(function),
            "{name} stays descriptor-modeled, never neutral"
        );
        assert_eq!(
            endpoint_class(function),
            Some(EndpointClass::ModeledAffecting),
            "{name} stays modeled"
        );
        assert_eq!(
            super::journal_class_for_descriptor(function + 1),
            2,
            "{name}"
        );
    }
    for name in ["C_GetInfo", "C_GetTokenInfo", "C_GetMechanismInfo"] {
        let function = crate::kinds::function_id(name).expect("catalog holds the info call");
        assert_eq!(
            endpoint_class(function),
            Some(EndpointClass::ProvedIrrelevant),
            "{name} stays proved-irrelevant"
        );
        assert_eq!(
            super::journal_class_for_descriptor(function + 1),
            1,
            "{name}"
        );
    }
}

/// Length entry selection: with the flag on, the 11 length
/// endpoints and the 2 relay outers link the length entry; every
/// other endpoint links the base entry in both modes. Each
/// single-name slot carries its own descriptor beside its name.
#[test]
fn journal_length_entry_program_selects_pair_per_endpoint() {
    use super::{LENGTH_PROGRAMS, PROGRAMS, is_length_endpoint, journal_entry_program_for_names};
    assert_eq!(
        LENGTH_PROGRAMS,
        ["p11_entry_journal_length", "p11_return_journal_length"]
    );
    let length = [
        "C_Sign",
        "C_SignRecover",
        "C_SignFinal",
        "C_Verify",
        "C_VerifyFinal",
        "C_Encrypt",
        "C_Decrypt",
        "C_WrapKey",
        "C_UnwrapKey",
        "C_EncapsulateKey",
        "C_DecapsulateKey",
        "C_VerifySignature",
        "C_VerifySignatureFinal",
    ];
    for name in length {
        let descriptor = crate::kinds::function_id(name).unwrap() + 1;
        let names = vec![name.to_string()];
        assert!(
            is_length_endpoint(descriptor),
            "{name} is a length endpoint"
        );
        assert_eq!(
            journal_entry_program_for_names(descriptor, &names, true),
            LENGTH_PROGRAMS[0],
            "{name}: flag on links the length entry"
        );
        assert_eq!(
            journal_entry_program_for_names(descriptor, &names, false),
            PROGRAMS[0],
            "{name}: flag off links the base entry"
        );
    }
    let mut base: Vec<(u32, Vec<String>)> = vec![
        (0, Vec::new()),
        (MAX_DESCRIPTORS, Vec::new()),
        (MAX_DESCRIPTORS + 1, Vec::new()),
        (u32::MAX, Vec::new()),
    ];
    for name in [
        "C_Initialize",
        "C_SignInit",
        "C_Digest",
        "C_GenerateKey",
        "C_GetInfo",
        "C_GetTokenInfo",
        "C_GetMechanismInfo",
    ] {
        base.push((
            crate::kinds::function_id(name).unwrap() + 1,
            vec![name.to_string()],
        ));
    }
    for (descriptor, names) in &base {
        assert!(
            !is_length_endpoint(*descriptor),
            "descriptor {descriptor} is not length"
        );
        for key_sizes in [false, true] {
            assert_eq!(
                journal_entry_program_for_names(*descriptor, names, key_sizes),
                PROGRAMS[0],
                "descriptor {descriptor}: base entry in both modes"
            );
        }
    }
}

/// Length entry selection across aliased names: a slot links the
/// length entry only when its canonical descriptor names a length
/// endpoint AND every name agrees on the canonical row's shape. A
/// `C_Verify`/`C_VerifyFinal` slot keeps the base entry (scalar
/// args 4 vs 2); a skew (relay outers included) fails closed.
#[test]
fn journal_length_entry_program_requires_name_agreement() {
    use super::{
        LENGTH_PROGRAMS, PROGRAMS, journal_entry_program_for_names, slot_takes_length_pair,
    };
    fn descriptor(name: &str) -> u32 {
        crate::kinds::function_id(name).unwrap() + 1
    }
    fn names(list: &[&str]) -> Vec<String> {
        list.iter().map(ToString::to_string).collect()
    }
    // The conflicting alias (two scalar shapes): base in both modes.
    let pair = names(&["C_Verify", "C_VerifyFinal"]);
    assert!(!slot_takes_length_pair(descriptor("C_Verify"), &pair));
    for key_sizes in [false, true] {
        assert_eq!(
            journal_entry_program_for_names(descriptor("C_Verify"), &pair, key_sizes),
            PROGRAMS[0],
            "aliased Verify slot keeps the base entry"
        );
    }
    // Each single name keeps its own length entry with the flag.
    for name in ["C_Verify", "C_VerifyFinal"] {
        let single = names(&[name]);
        assert!(slot_takes_length_pair(descriptor(name), &single));
        assert_eq!(
            journal_entry_program_for_names(descriptor(name), &single, true),
            LENGTH_PROGRAMS[0],
            "{name} links the length entry"
        );
        assert_eq!(
            journal_entry_program_for_names(descriptor(name), &single, false),
            PROGRAMS[0],
            "{name} links the base entry without the flag"
        );
    }
    // Identical shapes agree (C_Sign/C_SignRecover: cell 4, base 3).
    let signs = names(&["C_Sign", "C_SignRecover"]);
    assert!(slot_takes_length_pair(descriptor("C_Sign"), &signs));
    assert_eq!(
        journal_entry_program_for_names(descriptor("C_Sign"), &signs, true),
        LENGTH_PROGRAMS[0]
    );
    // Indeterminate and skewed slots keep the base entry: a
    // length name beside a name without a shape, an empty name
    // set, and a descriptor that is not the names' shape.
    for (candidate, slot_names) in [
        (descriptor("C_Sign"), names(&["C_Sign", "C_SignInit"])),
        (descriptor("C_Verify"), names(&["C_Verify", "C_GetInfo"])),
        (descriptor("C_Sign"), names(&[])),
        (descriptor("C_Sign"), names(&["C_Verify"])),
        (descriptor("C_Verify"), names(&["C_Sign"])),
        (0, names(&["C_Sign"])),
        (descriptor("C_VerifySignature"), names(&["C_Verify"])),
        (descriptor("C_Verify"), names(&["C_VerifySignature"])),
    ] {
        assert!(
            !slot_takes_length_pair(candidate, &slot_names),
            "descriptor {candidate} with {slot_names:?} keeps the base pair"
        );
        assert_eq!(
            journal_entry_program_for_names(candidate, &slot_names, true),
            PROGRAMS[0]
        );
    }
}

/// Per-group returns derive from the group's entry program, and a
/// mixed pair (entry+return never mixed) is refused loudly: a mixed
/// plan would strand the stash and is a planner bug.
#[test]
fn journal_length_return_derives_from_entry_and_refuses_mixed() {
    use super::{LENGTH_PROGRAMS, PROGRAMS, journal_return_program, validate_journal_group_pair};
    assert_eq!(journal_return_program(PROGRAMS[0]), PROGRAMS[1]);
    assert_eq!(
        journal_return_program(LENGTH_PROGRAMS[0]),
        LENGTH_PROGRAMS[1]
    );
    validate_journal_group_pair(PROGRAMS[0], PROGRAMS[1]).unwrap();
    validate_journal_group_pair(LENGTH_PROGRAMS[0], LENGTH_PROGRAMS[1]).unwrap();
    for (entry, ret) in [
        (PROGRAMS[0], LENGTH_PROGRAMS[1]),
        (LENGTH_PROGRAMS[0], PROGRAMS[1]),
    ] {
        let error = validate_journal_group_pair(entry, ret).unwrap_err();
        let text = format!("{error:#}");
        assert!(text.contains(entry), "{text}");
        assert!(text.contains(ret), "{text}");
        assert!(text.contains("mixed"), "{text}");
    }
}

/// Load-set growth (§8.5/§8.6): flag off loads exactly today's
/// set (length pair absent, never even verified); flag on adds
/// exactly the length pair. Aya verifies each program at its own
/// load, so the load plan is the verification gate.
#[test]
fn journal_load_programs_grows_with_flag() {
    use super::{LENGTH_PROGRAMS, PROGRAMS, journal_expected_programs, journal_load_programs};
    let off = journal_load_programs(false);
    let on = journal_load_programs(true);
    assert_eq!(off, journal_expected_programs());
    for name in PROGRAMS {
        assert!(off.contains(name) && on.contains(name), "{name}");
    }
    for name in LENGTH_PROGRAMS {
        assert!(!off.contains(name), "{name} never loads with the flag off");
        assert!(on.contains(name), "{name} loads with the flag on");
    }
    assert_eq!(on.len(), off.len() + LENGTH_PROGRAMS.len());
    let mut grown = off.clone();
    grown.extend(LENGTH_PROGRAMS);
    assert_eq!(on, grown);
}

/// Object-inventory shapes (§8.5): the embedded journal object
/// carries exactly one frozen shape — base (P0) or base plus the
/// length pair (FULL) — and a partial pair matches neither. The
/// flag selects the load subset, never the object content.
#[test]
fn journal_inventory_accepts_exactly_one_frozen_shape() {
    use super::{LENGTH_PROGRAMS, journal_inventory_shapes, journal_object};
    if env!("P11SCOPE_JOURNAL_ENABLED") != "1" {
        assert_eq!(env!("P11SCOPE_JOURNAL_OUTPUTS"), "");
        return;
    }
    let (base, full) = journal_inventory_shapes();
    for name in LENGTH_PROGRAMS {
        assert!(!base.contains(name), "{name} absent from the base shape");
        assert!(full.contains(name), "{name} present in the FULL shape");
    }
    assert_eq!(full.len(), base.len() + LENGTH_PROGRAMS.len());
    let parsed = aya_obj::Object::parse(journal_object()).expect("journal bytes parse");
    let actual: std::collections::BTreeSet<&str> =
        parsed.programs.keys().map(String::as_str).collect();
    assert!(
        actual == base || actual == full,
        "the journal object matches one frozen shape"
    );
    if cfg!(feature = "stub-object-attributes") {
        assert_eq!(actual, base, "the P0 flavor omits the length pair");
    } else {
        assert_eq!(actual, full, "the FULL flavor carries the length pair");
    }
    for missing in LENGTH_PROGRAMS {
        let mut partial = full.clone();
        assert!(partial.remove(missing));
        assert_ne!(partial, base, "partial pair matches neither shape");
        assert_ne!(partial, full, "partial pair matches neither shape");
    }
}

/// The `EVIDENCE_START` reservation follows the flag: the full
/// 16384-row stash with the flag on, exactly one row with the flag
/// off (the loader overrides `max_entries` to 1).
#[test]
fn journal_evidence_start_entries_follow_flag() {
    use super::evidence_start_entries;
    assert_eq!(evidence_start_entries(true), 16_384);
    assert_eq!(evidence_start_entries(false), 1);
}
