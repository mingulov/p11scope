
#[test]
fn stats_map_slots_follow_the_detailed_plan_and_skip_counter_objects() {
    use crate::plan::AdmissionPolicy;
    // Detailed sessions load STATS at the plan's sized ceiling, even
    // when it equals the compiled default (a no-op override).
    assert_eq!(
        super::stats_map_slots(AdmissionPolicy::detailed(), false),
        Some(p11scope_ebpf_common::MAX_SLOTS)
    );
    // The sized ceiling clamps into 512..=MAX_SLOTS on every build.
    assert_eq!(
        super::stats_map_slots(AdmissionPolicy::detailed_sized(662), false),
        Some(662.min(p11scope_ebpf_common::MAX_SLOTS))
    );
    // Counter sessions keep their own fixed STATS: no resize.
    let budget = crate::capacity::CounterBudget::new(512).unwrap();
    assert_eq!(
        super::stats_map_slots(AdmissionPolicy::Counters(budget), true),
        None
    );
    // Inventory plans never reach the Detailed loader either.
    let budget = crate::capacity::inventory_endpoint_budget(Some(64)).unwrap();
    assert_eq!(
        super::stats_map_slots(AdmissionPolicy::Inventory(budget), false),
        None
    );
}

/// Refusal dispute table: exactly the refusals that may leave a
/// set switch under the unchanged semantic retained entry dispute
/// attestation — an observed set cell, or a commit whose write
/// landed but whose read-back failed or disagreed (even a zero
/// read-back: BPF may have narrowed calls between the write and
/// the read). Every other refusal wrote nothing and observed no
/// set cell, so the slot keeps today's path undisputed.
#[test]
fn in_place_downgrade_refusal_dispute_table() {
    use super::InPlaceDowngradeRefusal::*;
    assert!(SwitchAlreadySet.disputes_attestation());
    assert!(SwitchReadBack("unreadable".to_string()).disputes_attestation());
    for read in [0, 1, 2] {
        assert!(
            SwitchReadBackMismatch(read).disputes_attestation(),
            "read-back {read} disputes"
        );
    }
    for refusal in [
        NoRetainedTarget,
        NewDescriptorNotCountOnly(3),
        NewSemanticsNotCountOnly,
        OldDescriptorAlreadyCountOnly,
        AttachKeyChanged,
        NoLiveLink,
        UnsafeDecoderBuild,
        SwitchNotArmed,
        NoLiveEntryLink,
        LiveEntryProgramMismatch {
            expected: "p11_entry",
        },
        ResolvedEntryProgramMismatch {
            resolved: "p11_entry",
            expected: "p11_entry_journal",
        },
        NoSwitchMap,
        SwitchMapShape("shape".to_string()),
        SwitchRead("unreadable".to_string()),
        SwitchWrite("unwritable".to_string()),
    ] {
        assert!(
            !refusal.disputes_attestation(),
            "{refusal:?} must not dispute"
        );
    }
}

/// Journal-aware resolution, behaviorally: journal sessions keep
/// the journal pair for every semantics flavor, while non-journal
/// sessions resolve through the attach-time programs (plain,
/// template triple, ia32).
#[test]
fn downgrade_entry_program_resolves_each_flavor() {
    use p11scope_ebpf_common::{SlotSemantics, semantic_flags};
    use scopekit_elf::ElfAbi;
    let count_only = SlotSemantics::COUNT_ONLY;
    let template_pair = SlotSemantics {
        template1_arg: 1,
        ..count_only
    };
    let template_types = SlotSemantics {
        semantic_flags: semantic_flags::TEMPLATE0_TYPES_ONLY,
        ..count_only
    };
    let template = SlotSemantics {
        template0_arg: 1,
        ..count_only
    };
    let safe = super::CapturePolicy::Allowlisted;
    let unsafe_policy = super::CapturePolicy::UnsafeUnvalidatedMetadata;
    let sign = crate::kinds::function_id("C_Sign").unwrap() + 1;
    let init = crate::kinds::function_id("C_SignInit").unwrap() + 1;
    let verify = crate::kinds::function_id("C_Verify").unwrap() + 1;
    let empty: Vec<String> = Vec::new();
    let sign_names = vec!["C_Sign".to_string()];
    let init_names = vec!["C_SignInit".to_string()];
    let verify_pair = vec!["C_Verify".to_string(), "C_VerifyFinal".to_string()];
    let verify_names = vec!["C_Verify".to_string()];
    for (
        journal,
        semantics,
        policy,
        object_has_unsafe,
        abi,
        descriptor,
        names,
        key_sizes,
        expected,
    ) in [
        (
            false,
            &count_only,
            safe,
            false,
            ElfAbi::Lp64,
            0,
            &empty,
            false,
            "p11_entry",
        ),
        (
            false,
            &template_pair,
            unsafe_policy,
            true,
            ElfAbi::Lp64,
            0,
            &empty,
            false,
            "p11_entry_template_pair",
        ),
        (
            false,
            &template_types,
            unsafe_policy,
            true,
            ElfAbi::Lp64,
            0,
            &empty,
            false,
            "p11_entry_template_types",
        ),
        (
            false,
            &template,
            unsafe_policy,
            true,
            ElfAbi::Lp64,
            0,
            &empty,
            false,
            "p11_entry_template",
        ),
        (
            false,
            &count_only,
            safe,
            true,
            ElfAbi::Ilp32,
            0,
            &empty,
            false,
            "p11_entry_ia32",
        ),
        (
            true,
            &count_only,
            safe,
            false,
            ElfAbi::Lp64,
            init,
            &init_names,
            false,
            "p11_entry_journal",
        ),
        (
            true,
            &template_pair,
            unsafe_policy,
            true,
            ElfAbi::Ilp32,
            init,
            &init_names,
            false,
            "p11_entry_journal",
        ),
        // Length slots narrowed under --key-sizes keep their length
        // entry (in-place); without the flag they keep the base pair.
        (
            true,
            &count_only,
            safe,
            false,
            ElfAbi::Lp64,
            sign,
            &sign_names,
            true,
            "p11_entry_journal_length",
        ),
        (
            true,
            &count_only,
            safe,
            false,
            ElfAbi::Lp64,
            sign,
            &sign_names,
            false,
            "p11_entry_journal",
        ),
        (
            true,
            &count_only,
            safe,
            false,
            ElfAbi::Lp64,
            init,
            &init_names,
            true,
            "p11_entry_journal",
        ),
        // A conflicting alias keeps the base entry with the flag,
        // like a descriptor/names skew: the length pair needs
        // agreement, like attach time.
        (
            true,
            &count_only,
            safe,
            false,
            ElfAbi::Lp64,
            verify,
            &verify_pair,
            true,
            "p11_entry_journal",
        ),
        (
            true,
            &count_only,
            safe,
            false,
            ElfAbi::Lp64,
            sign,
            &verify_names,
            true,
            "p11_entry_journal",
        ),
    ] {
        assert_eq!(
            super::downgrade_entry_program(
                journal,
                semantics,
                policy,
                object_has_unsafe,
                abi,
                descriptor,
                names,
                key_sizes
            ),
            expected,
            "journal={journal} abi={abi:?} descriptor={descriptor} key_sizes={key_sizes}"
        );
    }
}

/// Template pair calls narrow through the pair entry's stored
/// bit: the tail-called continuation resolves START instead of
/// re-reading the switch, so a flip landing between the pair's
/// read and the continuation cannot split the call. Only the
/// program text shows this; no test can time the flip.
#[test]
fn template_pair_continuation_cannot_split_across_a_flip() {
    let bpf = crate::test_support::split_sources::read("crates/ebpf/src/main.rs");
    let continuation = bpf
        .split_once("fn p11_entry_template_second_impl(")
        .and_then(|(_, tail)| tail.split_once("\n}\n"))
        .expect("the pair's continuation")
        .0;
    assert!(continuation.contains("switched_at_entry(start.capture)"));
    assert!(!continuation.contains("slot_count_only"));
}

use p11scope_ebpf_common::object_wire::{
    OBJECT_ACTION_ACCESS, OBJECT_ACTION_COPY, ObjectDescriptorWire, none_object_wire,
    publish_object_descriptors,
};
use std::collections::BTreeMap;

#[test]
fn pid_start_tick_detailed_marker_present_accepts() {
    // I4: a marker Detailed session over an object carrying the
    // witness map validates it; the freeze seals it before any link.
    super::pid_start_tick_verdict(true, super::StaticRoots::Detailed, true)
        .expect("present witness accepts");
}

#[test]
fn pid_start_tick_detailed_marker_absent_refuses() {
    // I4: a marker Detailed object without the map is a stale
    // build; the session refuses instead of binding blind.
    assert!(super::pid_start_tick_verdict(false, super::StaticRoots::Detailed, true).is_err());
}

#[test]
fn pid_start_tick_detailed_marker_off_absent_accepts() {
    // I4: a Detailed build compiled without birth markers accepts
    // their absence.
    super::pid_start_tick_verdict(false, super::StaticRoots::Detailed, false)
        .expect("a marker-off Detailed object without the map accepts");
}

#[test]
fn pid_start_tick_detailed_marker_off_present_refuses() {
    // I4: a marker-off Detailed object carrying the map is a stale
    // build; the session refuses instead of trusting it.
    assert!(super::pid_start_tick_verdict(true, super::StaticRoots::Detailed, false).is_err());
}

#[test]
fn pid_start_tick_counter_present_refuses() {
    // I4: counter bank objects must not carry the witness map,
    // whatever the Detailed build selection is.
    for expected in [false, true] {
        assert!(
            super::pid_start_tick_verdict(true, super::StaticRoots::CounterBanks, expected)
                .is_err(),
            "counter banks with the map refuse (marker {expected})"
        );
    }
}

#[test]
fn pid_witness_is_expected_for_every_journal_session() {
    // I4: the journal object runs the exec birth in every build, so
    // a journal session requires and freezes the witness even when
    // the Detailed marker is compiled out; an ordinary session
    // follows the marker build selection.
    assert!(super::pid_witness_expected(true, false));
    assert!(super::pid_witness_expected(true, true));
    assert!(super::pid_witness_expected(false, true));
    assert!(!super::pid_witness_expected(false, false));
}

#[test]
fn pid_start_tick_counter_absent_accepts() {
    // I4: the healthy counter twin of the refusal above.
    for expected in [false, true] {
        super::pid_start_tick_verdict(false, super::StaticRoots::CounterBanks, expected)
            .expect("counter banks without the map accept");
    }
}

#[test]
fn return_admission_guards_cover_real_link_mutations_and_preserve_entry_only_paths() {
    fn body<'a>(source: &'a str, signature: &str) -> &'a str {
        source
            .split_once(signature)
            .unwrap()
            .1
            .split_once("\n    }")
            .unwrap()
            .0
    }
    fn contract(source: &str) -> bool {
        let guard = "self.require_return_probe_admission()?;";
        for (signature, mutation) in [
            (
                "    pub(crate) fn attach_targets(",
                "self.book.collecting()",
            ),
            (
                "    pub(crate) fn attach_dynamic_export(",
                "let (object, file_offset) = target;",
            ),
            (
                "    pub(super) fn rebuild_affected_groups(",
                "multi_prog_fd(",
            ),
        ] {
            let text = body(source, signature);
            if text.matches(guard).count() != 1 || text.find(guard) >= text.find(mutation) {
                return false;
            }
        }
        body(source, "    pub(crate) fn attach_targets(").contains(
                "if !targets.is_empty() {\n            self.require_return_probe_admission()?;\n        }"
            ) && body(source, "    pub(super) fn rebuild_affected_groups(").contains(
                "if !regrouped.is_empty() {\n            self.require_return_probe_admission()?;\n        }"
            ) && !body(source, "    pub(crate) fn attach_diagnostic_probe(").contains(guard)
                && !body(source, "    pub(crate) fn attach_dynamic_loader(").contains(guard)
    }
    let source = crate::test_support::split_sources::read("src/attach.rs");
    assert!(contract(source));
    for signature in [
        "    pub(crate) fn attach_targets(",
        "    pub(crate) fn attach_dynamic_export(",
        "    pub(super) fn rebuild_affected_groups(",
    ] {
        let start = source.find(signature).unwrap();
        let tail = source[start..].replacen(
            "self.require_return_probe_admission()?;",
            "Ok::<(), anyhow::Error>(())?;",
            1,
        );
        assert!(
            !contract(&format!("{}{}", &source[..start], tail)),
            "removed {signature}"
        );
    }
    let inventory = crate::test_support::split_sources::read("src/attach/inventory/activation.rs");
    assert!(!inventory.contains("require_return_probe_admission"));
    // Keymeta Task 7 (spec §17.4): the inventory info returns
    // take the same admission through the capture choke point
    // instead of the Detailed guard — every extend consults the
    // verdict before any return attaches, fresh endpoints
    // downgrade, and pending retries honor it. The verdict comes
    // from the shared backstop, never a local reimplementation.
    let capture = crate::test_support::split_sources::read("src/attach/inventory/capture.rs");
    fn top_body<'a>(source: &'a str, signature: &str) -> &'a str {
        source
            .split_once(signature)
            .unwrap()
            .1
            .split_once("\n}")
            .unwrap()
            .0
    }
    fn inventory_info_gate(source: &str) -> bool {
        top_body(source, "fn extend_entries_with<").contains("info_returns_admitted()")
            && top_body(source, "fn retry_info_returns<").contains("info_returns_admitted")
            && top_body(source, "fn info_returns_admitted(").contains("ensure_admission_assessed")
    }
    assert!(inventory_info_gate(capture));
    {
        let start = capture.find("fn extend_entries_with<").unwrap();
        let tail = capture[start..].replacen("info_returns_admitted()", "true", 1);
        assert!(
            !inventory_info_gate(&format!("{}{}", &capture[..start], tail)),
            "an extend that ignores the verdict must fail the contract"
        );
    }
}
