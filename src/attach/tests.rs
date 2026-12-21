//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach.rs

use super::publish_and_freeze_object_descriptors_with;
use crate::attach::capture::NativeDomainId;
use crate::fixture_guard::DieWithParent as _;
use crate::inventory_semantics::SemanticRefusal;
mod nest_slot_object_cells;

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

/// In-place count-only downgrade (A′): a planner replace that only
/// narrows a semantic slot to count-only on the same object+offset
/// flips the slot's `SLOT_COUNT_ONLY` switch instead of detaching
/// the old link and attaching a new one, so no call falls into a
/// detach/attach window. The downgrade carries every precondition:
/// the map is present, the slot has a live link, the retained
/// target names the same attach key, the old descriptor is
/// semantic and the new one is count-only, and the entry program
/// is unchanged (unsafe-decoder/ia32 builds take today's
/// detach+replace path). The switch is written as 1 and read back;
/// `retained_static` follows the new slot. No link is detached, no
/// link is attached, and `pid_pairs`/`global_retirements` are
/// untouched: there is no physical gap to disclose.
#[test]
fn downgrade_in_place_carries_the_preconditions_and_no_link_mutation() {
    fn body(source: &str) -> Option<&str> {
        source
            .split_once("    pub fn downgrade_in_place(")
            .map(|(_, tail)| tail)
            .and_then(|tail| tail.split_once("\n    }\n").map(|(text, _)| text))
    }
    const REQUIRED: [&str; 10] = [
        "\"SLOT_COUNT_ONLY\"",
        "has_slot_link",
        "AttachKey::of",
        "descriptor_index != 0",
        "descriptor_index == 0",
        "\"p11_entry\"",
        "unsafe_present",
        "SLOT_COUNT_ONLY_SET",
        "read back",
        "retained_static",
    ];
    const FORBIDDEN: [&str; 5] = [
        "detach_slots",
        "attach_targets",
        "pid_pairs",
        "global_retirements",
        "replace_targets",
    ];
    fn contract(source: &str) -> bool {
        let Some(text) = body(source) else {
            return false;
        };
        REQUIRED.iter().all(|marker| text.contains(marker))
            && FORBIDDEN.iter().all(|marker| !text.contains(marker))
    }
    let source = crate::test_support::split_sources::read("src/attach.rs");
    assert!(
        contract(source),
        "downgrade_in_place must carry every precondition with no link mutation"
    );
    for marker in REQUIRED {
        let start = source.find("    pub fn downgrade_in_place(").unwrap();
        // Full removal: several markers legitimately recur (both key
        // sides, both program names); the contract must fail only
        // when the marker is entirely absent.
        let tail = source[start..].replace(marker, "REMOVED");
        assert!(
            !contract(&format!("{}{}", &source[..start], tail)),
            "removed {marker}"
        );
    }
}

/// Narrowing-only switch: only a 0->1 write while the slot's link
/// is live. A slot whose switch is already set is refused back to
/// today's path instead of being written again, and the current
/// value is read before any write.
#[test]
fn count_only_switch_writes_narrow_only_while_a_link_is_live() {
    fn body(source: &str) -> Option<&str> {
        source
            .split_once("    pub fn downgrade_in_place(")
            .map(|(_, tail)| tail)
            .and_then(|tail| tail.split_once("\n    }\n").map(|(text, _)| text))
    }
    fn contract(source: &str) -> bool {
        let Some(text) = body(source) else {
            return false;
        };
        match (text.find("already set"), text.find(".set(")) {
            (Some(read), Some(write)) => read < write,
            _ => false,
        }
    }
    let source = crate::test_support::split_sources::read("src/attach.rs");
    assert!(
        contract(source),
        "downgrade_in_place must read the switch before its narrowing write"
    );
    let start = source.find("    pub fn downgrade_in_place(").unwrap();
    for marker in ["already set", ".set("] {
        let tail = source[start..].replacen(marker, "REMOVED", 1);
        assert!(
            !contract(&format!("{}{}", &source[..start], tail)),
            "removed {marker}"
        );
    }
}

/// Refused-commit composition: a downgrade whose switch write
/// landed but whose read-back failed leaves cell=1 under the
/// unchanged semantic retained entry — identical to the plan slot,
/// so the identical-entry fast path would hide it from the
/// switched-semantic refusal. `downgrade_in_place` therefore
/// records every refusal that may leave the switch set, and
/// `count_only_switched` unions those disputed indices with zero
/// extra cell reads, so revalidation refuses the slot instead of
/// attesting it.
#[test]
fn refused_downgrade_commit_disputes_attested_revalidation() {
    fn body<'a>(source: &'a str, signature: &str) -> Option<&'a str> {
        source
            .split_once(signature)
            .map(|(_, tail)| tail)
            .and_then(|tail| tail.split_once("\n    }\n").map(|(text, _)| text))
    }
    fn contract(source: &str) -> bool {
        let (Some(downgrade), Some(switched)) = (
            body(source, "    pub fn downgrade_in_place("),
            body(source, "    pub(super) fn count_only_switched("),
        ) else {
            return false;
        };
        downgrade.contains("disputes_attestation")
            && downgrade.contains("count_only_disputed")
            && switched.contains("count_only_disputed")
    }
    let source = crate::test_support::split_sources::read("src/attach.rs");
    assert!(
        contract(source),
        "a refused downgrade commit must dispute attested revalidation"
    );
    for (signature, marker) in [
        ("    pub fn downgrade_in_place(", "disputes_attestation"),
        ("    pub fn downgrade_in_place(", "count_only_disputed"),
        (
            "    pub(super) fn count_only_switched(",
            "count_only_disputed",
        ),
    ] {
        let start = source.find(signature).unwrap();
        let tail = source[start..].replacen(marker, "REMOVED", 1);
        assert!(
            !contract(&format!("{}{}", &source[..start], tail)),
            "removed {marker} after {signature:?}"
        );
    }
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

/// Attach-time narrowing guard: a slot whose count-only switch is
/// set refuses a semantic attach at that index; count-only
/// (descriptor 0) stays admitted, so a planner that never
/// re-raises count-only slots keeps working. An absent map and a
/// present but wrong-shaped map both stay open (the BPF read
/// fails open too, so skipping keeps userspace coherent with
/// what the probes run); Packet 2 owns that gate. The skip arms
/// are pinned by the `.and_then` chain itself — comment-only pins
/// would still pass with the skip deleted.
#[test]
fn attach_refuses_a_set_switch_unless_the_slot_is_count_only() {
    fn body(source: &str) -> Option<&str> {
        source
            .split_once("    pub(crate) fn attach_targets(")
            .map(|(_, tail)| tail)
            .and_then(|tail| tail.split_once("\n    }\n").map(|(text, _)| text))
    }
    fn contract(source: &str) -> bool {
        let Some(text) = body(source) else {
            return false;
        };
        text.contains("\"SLOT_COUNT_ONLY\"")
            && text.contains("count-only switch is set")
            && text.contains(".and_then(|map| Array::try_from(map).ok())")
    }
    let source = crate::test_support::split_sources::read("src/attach.rs");
    assert!(
        contract(source),
        "attach_targets must refuse a set switch for a semantic slot"
    );
    let start = source.find("    pub(crate) fn attach_targets(").unwrap();
    for marker in [
        "\"SLOT_COUNT_ONLY\"",
        "count-only switch is set",
        ".and_then(|map| Array::try_from(map).ok())",
    ] {
        let tail = source[start..].replacen(marker, "REMOVED", 1);
        assert!(
            !contract(&format!("{}{}", &source[..start], tail)),
            "removed {marker}"
        );
    }
}

/// In-place downgrade (A′): the narrowed slot's entry program
/// resolves journal-aware, mirroring the attach-time resolver: a
/// journal session's count-only slot keeps `p11_entry_journal`,
/// never the plain `p11_entry` the non-journal resolver returns
/// for every lp64 count-only slot.
#[test]
fn downgrade_entry_program_resolves_journal_aware() {
    fn body<'a>(source: &'a str, signature: &str, end: &str) -> Option<&'a str> {
        source
            .split_once(signature)
            .map(|(_, tail)| tail)
            .and_then(|tail| tail.split_once(end).map(|(text, _)| text))
    }
    fn contract(source: &str) -> bool {
        let (Some(downgrade), Some(helper)) = (
            body(source, "    pub fn downgrade_in_place(", "\n    }\n"),
            body(source, "fn downgrade_entry_program(", "\n}\n"),
        ) else {
            return false;
        };
        downgrade.contains("downgrade_entry_program(")
            && helper
                .contains("journal::journal_entry_program_for_names(descriptor, names, key_sizes)")
            && helper.contains("entry_program(semantics, policy, object_has_unsafe, target_abi)")
    }
    let source = crate::test_support::split_sources::read("src/attach.rs");
    assert!(
        contract(source),
        "downgrade_in_place must resolve the narrowed entry program journal-aware"
    );
    for (signature, marker) in [
        ("    pub fn downgrade_in_place(", "downgrade_entry_program("),
        (
            "fn downgrade_entry_program(",
            "journal::journal_entry_program_for_names(descriptor, names, key_sizes)",
        ),
        (
            "fn downgrade_entry_program(",
            "entry_program(semantics, policy, object_has_unsafe, target_abi)",
        ),
    ] {
        let start = source.find(signature).unwrap();
        let tail = source[start..].replacen(marker, "REMOVED", 1);
        assert!(
            !contract(&format!("{}{}", &source[..start], tail)),
            "removed {marker}"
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
    use p11scope_manifest::elf::ElfAbi;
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

/// In-place downgrade (A′): descriptor 0 alone does not make a
/// count-only slot. The downgrade refuses a new slot whose
/// semantics are not `SlotSemantics::COUNT_ONLY`, so userspace
/// metadata and the narrowed BPF slot cannot disagree.
#[test]
fn downgrade_in_place_requires_count_only_semantics() {
    fn body(source: &str) -> Option<&str> {
        source
            .split_once("    pub fn downgrade_in_place(")
            .map(|(_, tail)| tail)
            .and_then(|tail| tail.split_once("\n    }\n").map(|(text, _)| text))
    }
    fn contract(source: &str) -> bool {
        let Some(text) = body(source) else {
            return false;
        };
        text.contains("SlotSemantics::COUNT_ONLY")
    }
    let source = crate::test_support::split_sources::read("src/attach.rs");
    assert!(
        contract(source),
        "downgrade_in_place must require COUNT_ONLY semantics on the new slot"
    );
    let start = source.find("    pub fn downgrade_in_place(").unwrap();
    let tail = source[start..].replacen("SlotSemantics::COUNT_ONLY", "REMOVED", 1);
    assert!(
        !contract(&format!("{}{}", &source[..start], tail)),
        "removed SlotSemantics::COUNT_ONLY"
    );
}

/// In-place downgrade (A′): the outcome is `#[must_use]` and every
/// refusal carries a named reason, so Packet 2 classifies write
/// vs read-back failure without matching message text, and an
/// ignored outcome cannot silently leave a semantic link live.
#[test]
fn downgrade_outcome_uses_a_named_refusal_reason() {
    fn contract(source: &str) -> bool {
        source.contains("#[must_use]\npub struct InPlaceDowngradeOutcome")
            && source.contains("pub refused: Vec<(u32, InPlaceDowngradeRefusal)>")
            && source.contains("pub enum InPlaceDowngradeRefusal")
    }
    let source = crate::test_support::split_sources::read("src/attach.rs");
    assert!(
        contract(source),
        "InPlaceDowngradeOutcome must be must_use with a refusal-reason enum"
    );
    for marker in [
        "#[must_use]\npub struct InPlaceDowngradeOutcome",
        "pub refused: Vec<(u32, InPlaceDowngradeRefusal)>",
        "pub enum InPlaceDowngradeRefusal",
    ] {
        assert!(
            !contract(&source.replace(marker, "REMOVED")),
            "removed {marker}"
        );
    }
}

/// In-place downgrade (A′) on an attested session: a retained slot
/// narrowed to descriptor 0 keeps validating while its
/// `SLOT_COUNT_ONLY` cell is set — same attach key, object, path
/// and ABI, `COUNT_ONLY` semantics — so later admissions keep
/// working after a downgrade instead of failing the whole set.
#[test]
fn validate_with_accepts_a_switched_count_only_retained_slot() {
    fn body(source: &str) -> Option<&str> {
        source
            .split_once("    pub(super) fn validate_with(")
            .map(|(_, tail)| tail)
            .and_then(|tail| tail.split_once("\n    }\n").map(|(text, _)| text))
    }
    fn contract(source: &str) -> bool {
        let Some(text) = body(source) else {
            return false;
        };
        text.contains("switched.contains(")
            && text.contains("SlotSemantics::COUNT_ONLY")
            && text.contains("AttachKey::of")
    }
    let source = crate::test_support::split_sources::read("src/attach.rs");
    assert!(
        contract(source),
        "validate_with must accept a switched count-only retained slot"
    );
    // Full removal: the markers legitimately recur (both key
    // sides, the parameter and its use); the contract must fail
    // only when a marker is entirely absent.
    let start = source.find("    pub(super) fn validate_with(").unwrap();
    for marker in [
        "switched.contains(",
        "SlotSemantics::COUNT_ONLY",
        "AttachKey::of",
    ] {
        let tail = source[start..].replace(marker, "REMOVED");
        assert!(
            !contract(&format!("{}{}", &source[..start], tail)),
            "removed {marker}"
        );
    }
}

/// Template pair calls narrow through the pair entry's stored
/// bit: the tail-called continuation resolves START instead of
/// re-reading the switch, so a flip landing between the pair's
/// read and the continuation cannot split the call. The
/// `downgrade_in_place` unsafe-decoder refusal stays as defense
/// in depth, and this twin pins the conjunction.
#[test]
fn template_pair_continuation_cannot_split_across_a_flip() {
    fn blocked<'a>(source: &'a str, signature: &str, end: &str) -> Option<&'a str> {
        source
            .split_once(signature)
            .map(|(_, tail)| tail)
            .and_then(|tail| tail.split_once(end).map(|(text, _)| text))
    }
    fn contract(attach: &str, bpf: &str) -> bool {
        let (Some(downgrade), Some(continuation)) = (
            blocked(attach, "    pub fn downgrade_in_place(", "\n    }\n"),
            blocked(bpf, "fn p11_entry_template_second_impl(", "\n}\n"),
        ) else {
            return false;
        };
        downgrade.contains("unsafe-decoder build takes today's path")
            && continuation.contains("switched_at_entry(start.capture)")
            && !continuation.contains("slot_count_only")
    }
    let attach = crate::test_support::split_sources::read("src/attach.rs");
    // Runtime read, not `include_str!`: depcheck forbids
    // data-includes of Rust-shaped files a hidden module could
    // launder through (round 7); the bytes are identical.
    let bpf_text = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("crates/ebpf/src/main.rs"),
    )
    .expect("read eBPF main source");
    assert!(
        contract(attach, &bpf_text),
        "the template continuation resolves the stored bit with no re-read"
    );
    let start = attach.find("    pub fn downgrade_in_place(").unwrap();
    let tail = attach[start..].replacen("unsafe-decoder build takes today's path", "REMOVED", 1);
    assert!(
        !contract(&format!("{}{}", &attach[..start], tail), &bpf_text),
        "removed the unsafe refusal"
    );
    let start = bpf_text.find("fn p11_entry_template_second_impl(").unwrap();
    let head = &bpf_text[..start];
    let rest = &bpf_text[start..];
    // A continuation-side re-read must fail: the bit threads
    // through START instead.
    let first_nl = rest.find('\n').unwrap();
    let tail = format!(
        "{}\n    let _ = slot_count_only(slot);{}",
        &rest[..first_nl],
        &rest[first_nl..]
    );
    assert!(
        !contract(attach, &format!("{head}{tail}")),
        "added a continuation re-read"
    );
    // A continuation that ignores the stored bit must fail.
    let tail = rest.replacen("switched_at_entry(start.capture)", "REMOVED", 1);
    assert!(
        !contract(attach, &format!("{head}{tail}")),
        "removed the stored-bit read"
    );
}

/// Loader parity: the capture loader resizes the count-only switch
/// beside STATS, so a sized Detailed session and the switch agree
/// on the slot universe.
#[test]
fn capture_loader_resizes_the_count_only_switch_with_stats() {
    fn body(source: &str) -> Option<&str> {
        source
            .split_once("fn load_capture_object_bytes_with_images(")
            .map(|(_, tail)| tail)
            .and_then(|tail| tail.split_once("\n}\n").map(|(text, _)| text))
    }
    fn contract(source: &str) -> bool {
        let Some(text) = body(source) else {
            return false;
        };
        match (
            text.find("loader.map_max_entries(\"STATS\", slots);"),
            text.find("loader.map_max_entries(\"SLOT_COUNT_ONLY\", slots);"),
        ) {
            (Some(stats), Some(switch)) => stats < switch,
            _ => false,
        }
    }
    let source = crate::test_support::split_sources::read("src/attach.rs");
    assert!(
        contract(source),
        "the capture loader must resize SLOT_COUNT_ONLY beside STATS"
    );
    let start = source
        .find("fn load_capture_object_bytes_with_images(")
        .unwrap();
    let tail = source[start..].replacen(
        "loader.map_max_entries(\"SLOT_COUNT_ONLY\", slots);",
        "loader.map_max_entries(\"SLOT_COUNT_ONLY\", 1);",
        1,
    );
    assert!(
        !contract(&format!("{}{}", &source[..start], tail)),
        "a fixed switch size must not satisfy the STATS parity"
    );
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
                "self.native_retirement.collected_blocking()",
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
    // Keymeta Task 7 (spec §17.4): info endpoints substitute the
    // inventory info entries; the inventory link set stays
    // entry-only plus the single info return (no journal
    // programs link here in any mode).
    assert!(inventory.contains("let program = match (entry.abi, entry.info_kind) {"));
    assert!(inventory.contains("(ElfAbi::Lp64, Some(_)) => \"p11_info_entry_lp64\""));
    assert!(inventory.contains("(ElfAbi::Ilp32, Some(_)) => \"p11_info_entry_ia32\""));
    assert!(inventory.contains("(ElfAbi::Lp64, None) => \"p11_usage_entry_lp64\""));
    assert!(inventory.contains("(ElfAbi::Ilp32, None) => \"p11_usage_entry_ia32\""));
    assert!(inventory.contains("program: \"p11_info_return\""));
}

/// Pause thread-birth dating trusts the attach clock: every provider
/// attach body must stamp it before its first link mutation, holding the
/// window in a named binding to the end of the body, and the loader and
/// diagnostic probes (no provider hooks) must not. Deleting a stamp, or
/// dropping its window at once (`let _ =`), would date births against an
/// instant before the attach, the unsafe direction.
#[test]
fn hook_attach_stamps_cover_every_provider_attach_and_skip_the_loader_and_diagnostic_probes() {
    fn body<'a>(source: &'a str, signature: &str) -> &'a str {
        source
            .split_once(signature)
            .unwrap()
            .1
            .split_once("\n    }")
            .unwrap()
            .0
    }
    const STAMP: &str = "crate::discovery::pause::hook_attach_window";
    const BINDING: &str = "let _attach_window =";
    const PROVIDER_ATTACHES: [(&str, &str); 3] = [
        (
            "    pub(crate) fn attach_targets(",
            "self.native_retirement.collected_blocking()",
        ),
        (
            "    pub(crate) fn attach_dynamic_export(",
            "attach_dynamic_export_with(",
        ),
        (
            "    pub(super) fn rebuild_affected_groups(",
            "multi_prog_fd(",
        ),
    ];
    const UNHOOKED: [&str; 2] = [
        "    pub(crate) fn attach_dynamic_loader(",
        "    pub(crate) fn attach_diagnostic_probe(",
    ];
    fn contract(source: &str) -> bool {
        PROVIDER_ATTACHES.iter().all(|(signature, mutation)| {
            let text = body(source, signature);
            let (Some(binding), Some(stamp)) = (text.find(BINDING), text.find(STAMP)) else {
                return false;
            };
            text.matches(STAMP).count() == 1
                && text.matches(BINDING).count() == 1
                && binding < stamp
                && !text[binding..stamp].contains(';')
                && text.find(mutation).is_some_and(|at| stamp < at)
        }) && UNHOOKED
            .iter()
            .all(|signature| !body(source, signature).contains(STAMP))
    }
    let source = crate::test_support::split_sources::read("src/attach.rs");
    assert!(contract(source));
    for (signature, _) in PROVIDER_ATTACHES {
        let start = source.find(signature).unwrap();
        let tail = source[start..].replacen(STAMP, "crate::discovery::pause::unstamped", 1);
        assert!(
            !contract(&format!("{}{}", &source[..start], tail)),
            "removed the stamp from {signature}"
        );
        let dropped = source[start..].replacen(BINDING, "let _ =", 1);
        assert!(
            !contract(&format!("{}{}", &source[..start], dropped)),
            "dropped the window at once in {signature}"
        );
    }
    for signature in UNHOOKED {
        let start = source.find(signature).unwrap();
        let opened = source[start..].find('{').unwrap() + start + 1;
        let stamped = format!(
            "{}\n        let _window = {STAMP}();{}",
            &source[..opened],
            &source[opened..]
        );
        assert!(!contract(&stamped), "stamped {signature}");
    }
}

/// The doctor self-probe must not need CAP_SYS_ADMIN where the host
/// proves uprobe-multi: a multi session links it, and the perf single
/// stays only as the fallback for a host that proves link_create but
/// refuses a pid-filtered link.
#[test]
fn diagnostic_probe_prefers_a_multi_link_on_multi_sessions() {
    fn body<'a>(source: &'a str, signature: &str) -> &'a str {
        source
            .split_once(signature)
            .unwrap()
            .1
            .split_once("\n    }")
            .unwrap()
            .0
    }
    let source = crate::test_support::split_sources::read("src/attach.rs");
    let text = body(source, "    pub(crate) fn attach_diagnostic_probe(");
    assert!(
        text.contains("AttachBackend::Multi"),
        "no multi branch in diagnostic attach"
    );
    assert!(
        text.contains("attach_group"),
        "diagnostic attach never links"
    );
    assert!(
        text.contains("UProbeScope::CallingProcess"),
        "perf fallback lost"
    );
}

#[test]
fn admission_refusals_precede_the_actual_session_factory_for_every_backend() {
    use super::{BackendSelection, CapturePolicy, Scope, Session};
    use crate::uretprobe_hazard::Action;
    let plan = crate::plan::build_from_reconciled_modules(&[]);
    let objects = crate::discovery::identity::PinnedObjects::empty();
    for backend in [
        BackendSelection::Auto,
        BackendSelection::Multi,
        BackendSelection::Singles,
    ] {
        for refusal in [
            Action::Refuse("unsafe kernel".into()),
            Action::NotPermitted("denied".into()),
            Action::FlavorMismatch("stale".into()),
        ] {
            let expected = match &refusal {
                Action::Refuse(_) => "unsafe kernel",
                Action::NotPermitted(_) => "denied",
                _ => "stale",
            };
            let error = Session::start_with_selected(
                &plan,
                &Scope::System,
                &objects,
                CapturePolicy::Allowlisted,
                None,
                None,
                None,
                backend,
                None,
                None,
                None,
                false,
                false,
                Ok(super::multi_host::MultiCapableHost::for_test()),
                || Err(refusal),
            )
            .err()
            .expect("refusal precedes backend selection and any BPF preparation");
            assert!(format!("{error:#}").contains(expected));
        }
    }
}

#[test]
fn empty_live_session_requires_host_admission_for_every_backend() {
    use super::{
        BackendSelection, CapturePolicy, MultiHostRefusal, MultiHostStage, Scope, Session,
    };
    let objects = crate::discovery::identity::PinnedObjects::empty();
    let plan = crate::plan::build_from_sources(&[], &[], &objects);
    assert!(plan.slots.is_empty());
    for selection in [
        BackendSelection::Auto,
        BackendSelection::Multi,
        BackendSelection::Singles,
    ] {
        for errno in [libc::EOPNOTSUPP, libc::EPERM, libc::EINVAL] {
            let refusal = MultiHostRefusal::for_test(MultiHostStage::SelfLink, Some(errno));
            let error = Session::start_with_selected(
                &plan,
                &Scope::System,
                &objects,
                CapturePolicy::Allowlisted,
                None,
                None,
                None,
                selection,
                None,
                None,
                None,
                false,
                false,
                Err(refusal),
                || panic!("host refusal must precede the return-probe assessment"),
            )
            .err()
            .expect("even an empty live plan requires a Multi-capable host");
            assert_eq!(
                error.downcast_ref::<MultiHostRefusal>(),
                Some(&refusal),
                "{error:#}"
            );
        }
    }
}

/// A real STOP_GATE mapping, with a second mapping standing in only for
/// native atomic updates. No Q receipt is constructed by the fixture.
struct FinishQGate {
    gate: super::StopGate,
    writer: std::ptr::NonNull<std::sync::atomic::AtomicU64>,
    len: usize,
    _file: std::fs::File,
}

impl FinishQGate {
    fn new() -> Self {
        use std::os::fd::{AsFd, AsRawFd};

        let file = tempfile::tempfile().unwrap();
        let len = usize::try_from(unsafe { libc::sysconf(libc::_SC_PAGESIZE) }).unwrap();
        file.set_len(u64::try_from(len).unwrap()).unwrap();
        let gate = super::StopGate::from_map_fd(file.as_fd()).unwrap();
        let mapping = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                file.as_raw_fd(),
                0,
            )
        };
        assert_ne!(mapping, libc::MAP_FAILED);
        Self {
            gate,
            writer: std::ptr::NonNull::new(mapping.cast()).unwrap(),
            len,
            _file: file,
        }
    }

    fn native_word(&self, value: u64) {
        // Both mappings refer to the same aligned AtomicU64 cell.
        unsafe { self.writer.as_ref() }.store(value, std::sync::atomic::Ordering::SeqCst);
    }
}

impl Drop for FinishQGate {
    fn drop(&mut self) {
        unsafe { libc::munmap(self.writer.as_ptr().cast(), self.len) };
    }
}

/// Reuse the Session's actual observer with the fanout scene's ORIGINAL
/// EVENTS drain. This owner retains its DISCOVERY drain and real mmap
/// STOP_GATE for the whole fixture; neither ring positions nor Q can be
/// supplied by a caller. It never polls, scrubs, or creates another EVENTS
/// cursor, and an observed Q leaves the DISCOVERY record undelivered.
pub(crate) struct CollectedFinishQObserverForTest {
    gate: FinishQGate,
    producers: super::SessionDrainProducers,
    discovery_domain: crate::events::DiscoveryDomain,
    discovery: crate::events::DiscoveryDrain<crate::events::ScriptedRecords>,
    detach: super::OwnedProducerDetach,
}

impl CollectedFinishQObserverForTest {
    pub(crate) fn new(producers: &super::SessionDrainProducers) -> Self {
        Self::with_discovery_bytes(producers, [vec![0]])
    }

    /// Choose the original fixture records before the retained drain is
    /// created. This does not change Q observation or accept positions.
    pub(crate) fn with_discovery_bytes(
        producers: &super::SessionDrainProducers,
        records: impl IntoIterator<Item = Vec<u8>>,
    ) -> Self {
        let records: Vec<_> = records.into_iter().collect();
        let bound = records.len();
        let discovery_domain = crate::events::DiscoveryDomain::test_standin(0xf1d5);
        Self {
            gate: FinishQGate::new(),
            producers: producers.clone(),
            discovery: crate::events::DiscoveryDrain::over_domain(
                crate::events::ScriptedRecords::records(records, bound),
                discovery_domain.clone(),
            ),
            discovery_domain,
            detach: super::OwnedProducerDetach::NotStarted,
        }
    }

    pub(crate) fn request_stop(&self) {
        self.gate.gate.request_stop();
    }

    /// The collected-deferral entry condition over the live gate word.
    pub(crate) fn collected_defer_entry_open(&self) -> bool {
        self.gate.gate.stop_requested() && self.gate.gate.quiescent()
    }

    /// Set the gate word directly. Production STOP never clears and
    /// never admits a body after quiescence; the states this reaches
    /// exist only to prove the deferral entry reads live state.
    pub(crate) fn set_gate_word_for_test(&self, word: u64) {
        self.gate.native_word(word);
    }

    pub(crate) fn discovery_domain(&self) -> &crate::events::DiscoveryDomain {
        &self.discovery_domain
    }

    pub(crate) fn discovery_remaining(&self) -> usize {
        self.discovery.source().remaining()
    }

    pub(crate) fn discovery_drain(
        &self,
    ) -> &crate::events::DiscoveryDrain<crate::events::ScriptedRecords> {
        &self.discovery
    }

    pub(super) fn retained_owner(&self) -> super::CollectedFinishQOwner<'_> {
        super::CollectedFinishQOwner {
            gate: &self.gate.gate,
            producers: &self.producers,
            discovery: &self.discovery_domain,
            detach: &self.detach,
        }
    }

    /// Borrow the SAME original drain used by the private Q observer.
    pub(crate) fn discovery_drain_mut(
        &mut self,
    ) -> &mut crate::events::DiscoveryDrain<crate::events::ScriptedRecords> {
        &mut self.discovery
    }

    pub(crate) fn observe(
        &self,
        expected: &super::SessionDrainProducers,
        grant: Option<&crate::semantics_objects::journal::SessionDrainGrant>,
        events: &crate::events::EventDrain<crate::events::ScriptedRecords>,
    ) -> anyhow::Result<Option<super::CollectedFinishQ>> {
        super::observe_collected_finish_q_with(
            super::CollectedFinishQOwner {
                gate: &self.gate.gate,
                producers: &self.producers,
                discovery: &self.discovery_domain,
                detach: &self.detach,
            },
            expected,
            grant,
            || {
                events
                    .consumption_cut()
                    .map_err(|reason| anyhow::anyhow!("original EVENTS cut refused: {reason:?}"))
            },
            || Ok(crate::events::discovery_drain_positions(&self.discovery)),
        )
    }
}

#[derive(Clone, Copy)]
enum FinishQReadControl {
    Normal,
    EventsError,
    DiscoveryError,
    LoseQuiescence,
}

struct FinishQFixture {
    gate: FinishQGate,
    producers: super::SessionDrainProducers,
    discovery_domain: crate::events::DiscoveryDomain,
    detach: super::OwnedProducerDetach,
    events: crate::events::EventDrain<crate::events::ScriptedRecords>,
    discovery: crate::events::DiscoveryDrain<crate::events::ScriptedRecords>,
    reads: std::cell::Cell<(usize, usize)>,
}

impl FinishQFixture {
    fn new(native: NativeDomainId) -> Self {
        use crate::events::{
            DiscoveryDomain, DiscoveryDrain, EventDrain, EventsDomain, ScriptedRecords,
        };

        let events = EventsDomain::test_standin(0xf1a1);
        let discovery_domain = DiscoveryDomain::test_standin(0xf1d1);
        Self {
            gate: FinishQGate::new(),
            producers: super::SessionDrainProducers::test_pair(native, events.clone()),
            discovery_domain: discovery_domain.clone(),
            detach: super::OwnedProducerDetach::NotStarted,
            events: EventDrain::over_domain(
                ScriptedRecords::records([vec![0], vec![0]], 4),
                events,
            ),
            discovery: DiscoveryDrain::over_domain(
                ScriptedRecords::records([vec![0]], 1),
                discovery_domain,
            ),
            reads: std::cell::Cell::new((0, 0)),
        }
    }

    fn observe(
        &self,
        expected: &super::SessionDrainProducers,
        grant: Option<&crate::semantics_objects::journal::SessionDrainGrant>,
        control: FinishQReadControl,
    ) -> anyhow::Result<Option<super::CollectedFinishQ>> {
        let owner = super::CollectedFinishQOwner {
            gate: &self.gate.gate,
            producers: &self.producers,
            discovery: &self.discovery_domain,
            detach: &self.detach,
        };
        // This is the SAME private observer builder that Session must
        // supply with its own fields. Only native ring reads are leaves.
        super::observe_collected_finish_q_with(
            owner,
            expected,
            grant,
            || {
                let (events, discovery) = self.reads.get();
                self.reads.set((events + 1, discovery));
                if matches!(control, FinishQReadControl::EventsError) {
                    anyhow::bail!("injected EVENTS position failure");
                }
                self.events
                    .consumption_cut()
                    .map_err(|reason| anyhow::anyhow!("EVENTS cut refused: {reason:?}"))
            },
            || {
                let (events, discovery) = self.reads.get();
                self.reads.set((events, discovery + 1));
                if matches!(control, FinishQReadControl::DiscoveryError) {
                    anyhow::bail!("injected DISCOVERY position failure");
                }
                if matches!(control, FinishQReadControl::LoseQuiescence) {
                    self.gate
                        .native_word(p11scope_ebpf_common::STOP_GATE_STOP | 1);
                }
                Ok(crate::events::discovery_drain_positions(&self.discovery))
            },
        )
    }
}

/// Removing either STOP or the count-zero condition would mint authority
/// before the actual native producer gate has reached Q.
#[test]
fn collected_finish_q_requires_actual_stopped_quiescence() {
    let _session_port: fn(
        &mut super::Session,
        &super::SessionDrainProducers,
        Option<&crate::semantics_objects::journal::SessionDrainGrant>,
    ) -> anyhow::Result<Option<super::CollectedFinishQ>> =
        super::Session::observe_collected_finish_q;
    let fixture = FinishQFixture::new(NativeDomainId::mint());
    for word in [0, 3, p11scope_ebpf_common::STOP_GATE_STOP | 3] {
        fixture.gate.native_word(word);
        assert!(
            fixture
                .observe(&fixture.producers, None, FinishQReadControl::Normal)
                .unwrap()
                .is_none()
        );
        assert_eq!(fixture.reads.get(), (0, 0));
    }
    fixture.gate.native_word(0);
    fixture.gate.gate.request_stop();
    let q = fixture
        .observe(&fixture.producers, None, FinishQReadControl::Normal)
        .unwrap()
        .unwrap();
    assert!(q.matches_owner(&fixture.producers, &fixture.discovery_domain));
    assert_eq!((q.events_stop(), q.discovery_stop()), (16, 8));
    assert_eq!(fixture.events.source().remaining(), 2);
    assert_eq!(fixture.discovery.source().remaining(), 1);
}

/// Numeric map IDs alone cannot splice another retained allocation;
/// optional drain metadata must neither be ignored nor upgraded from None.
#[test]
fn collected_finish_q_binds_producers_grant_and_detach_owner() {
    use crate::events::{DiscoveryDomain, EventsDomain};
    use crate::semantics_objects::journal::{SessionDrainGrant, tests::AttestationFixture};

    let mut admission = AttestationFixture::new(p11scope_ebpf_common::ImageIdentity {
        task_cookie: 71,
        exec_id: 0,
    });
    let mut fixture = FinishQFixture::new(admission.domain());
    fixture.gate.gate.request_stop();
    let input = admission.admit_function("C_CreateObject");
    let grant = SessionDrainGrant::observe(&fixture.producers, &input).unwrap();
    let foreign_events = super::SessionDrainProducers::test_pair(
        admission.domain(),
        EventsDomain::test_standin(0xf1a2),
    );
    let foreign_grant = SessionDrainGrant::observe(&foreign_events, &input).unwrap();
    let equal_id_allocation = super::SessionDrainProducers::test_pair(
        admission.domain(),
        EventsDomain::test_standin(0xf1a1),
    );
    let foreign_native = super::SessionDrainProducers::test_pair(
        NativeDomainId::mint(),
        fixture.producers.events.clone(),
    );
    assert!(grant.matches_producers(&fixture.producers));
    assert!(!grant.matches_producers(&foreign_events));
    assert!(!grant.matches_producers(&foreign_native));
    for expected in [&foreign_events, &equal_id_allocation, &foreign_native] {
        assert!(
            fixture
                .observe(expected, Some(&grant), FinishQReadControl::Normal)
                .is_err()
        );
    }
    assert!(
        fixture
            .observe(
                &fixture.producers,
                Some(&foreign_grant),
                FinishQReadControl::Normal
            )
            .is_err()
    );
    assert_eq!(fixture.reads.get(), (0, 0));
    let q = fixture
        .observe(&fixture.producers, Some(&grant), FinishQReadControl::Normal)
        .unwrap()
        .unwrap();
    assert!(q.matches_retained_grant(&grant));
    assert!(!q.matches_owner(&equal_id_allocation, &fixture.discovery_domain));
    assert!(!q.matches_owner(&fixture.producers, &DiscoveryDomain::test_standin(0xf1d1)));
    let negative_only = fixture
        .observe(&fixture.producers, None, FinishQReadControl::Normal)
        .unwrap()
        .unwrap();
    assert!(!negative_only.matches_retained_grant(&grant));
    for detach in [
        super::OwnedProducerDetach::Unproved,
        super::OwnedProducerDetach::Complete,
        super::OwnedProducerDetach::Pending {
            worker: super::CleanupWorker::pre_start_with_spawn(
                Box::new(|_, _| Ok(())),
                std::sync::Arc::new(|| std::time::Duration::ZERO),
                |_| Err(std::io::Error::other("fixture starts no cleanup thread")),
            ),
            started: std::time::Instant::now(),
            had_work: false,
            progress: cleanup_worker::DetachPollPrinter::new(),
        },
    ] {
        fixture.detach = detach;
        let before = fixture.reads.get();
        assert!(
            fixture
                .observe(&fixture.producers, Some(&grant), FinishQReadControl::Normal)
                .is_err()
        );
        assert_eq!(fixture.reads.get(), before);
    }
}

/// A single early gate read or swallowed position error must not mint Q.
#[test]
fn collected_finish_q_rechecks_quiescence_and_preserves_read_errors() {
    for control in [
        FinishQReadControl::EventsError,
        FinishQReadControl::DiscoveryError,
        FinishQReadControl::LoseQuiescence,
    ] {
        let fixture = FinishQFixture::new(NativeDomainId::mint());
        fixture.gate.gate.request_stop();
        let result = fixture.observe(&fixture.producers, None, control);
        if matches!(control, FinishQReadControl::LoseQuiescence) {
            assert!(result.unwrap().is_none());
            assert_eq!(fixture.reads.get(), (1, 1));
        } else {
            assert!(result.is_err());
        }
        assert_eq!(fixture.events.source().remaining(), 2);
        assert_eq!(fixture.discovery.source().remaining(), 1);
    }
}

/// Q is an upper bound, not an assertion that this original drained or
/// was clean. Another cursor and a post-Q write cannot fit that bound.
#[test]
fn collected_finish_q_bounds_original_cut_without_claiming_drain() {
    use crate::events::{EventDrain, ScriptedRecords};
    use std::ops::ControlFlow;

    let mut fixture = FinishQFixture::new(NativeDomainId::mint());
    let original = fixture.events.consumption_cut().unwrap();
    assert!(!original.is_drained());
    fixture.events.source_mut().push_record(vec![0]);
    fixture.gate.gate.request_stop();
    let q = fixture
        .observe(&fixture.producers, None, FinishQReadControl::Normal)
        .unwrap()
        .unwrap();
    assert_eq!(q.events_stop(), 24);
    assert!(q.covers_events_bounds(&original));
    assert!(!q.events_at_bound(&original));
    let other_cursor = EventDrain::over_domain(
        ScriptedRecords::records([], 0),
        fixture.producers.events.clone(),
    );
    assert!(!q.covers_events_bounds(&other_cursor.consumption_cut().unwrap()));
    fixture.events.poll(Some(1), |_| ControlFlow::Continue(()));
    let prefix = fixture.events.consumption_cut().unwrap();
    assert!(q.covers_events_bounds(&prefix));
    assert!(!q.events_at_bound(&prefix));
    assert_eq!(
        fixture.events.malformed(),
        1,
        "bounds do not erase observed loss"
    );
    fixture.events.poll(Some(2), |_| ControlFlow::Continue(()));
    let end = fixture.events.consumption_cut().unwrap();
    assert!(q.covers_events_bounds(&end));
    assert!(q.events_at_bound(&end));
    fixture.events.source_mut().push_record(vec![0]);
    assert!(!q.covers_events_bounds(&fixture.events.consumption_cut().unwrap()));
}

#[test]
fn object_transport_ordinary_policy_requires_verified_rows() {
    use super::{CapturePolicy, object_transport_rows_with};
    use std::sync::Arc;

    for command in ["profile", "trace"] {
        let policy = CapturePolicy::from_cli(command, false, false).unwrap();
        let rows = Arc::new(publish_object_descriptors());
        let mut reads = 0;
        let selected = object_transport_rows_with(policy, None, || {
            reads += 1;
            Ok(Arc::clone(&rows))
        })
        .unwrap()
        .unwrap();
        assert_eq!(reads, 1);
        assert!(Arc::ptr_eq(&selected, &rows));
        let refused = object_transport_rows_with(policy, None, || {
            anyhow::bail!("injected frozen-map readback failure")
        });
        assert!(
            refused.is_err(),
            "{command} must not silently fall back to 368-byte records"
        );
    }
}

#[test]
fn object_transport_attested_rows_are_shared_without_new_authority() {
    use super::{CapturePolicy, object_transport_rows_with};
    use std::sync::Arc;

    let rows = Arc::new(publish_object_descriptors());
    let selected = object_transport_rows_with(CapturePolicy::Allowlisted, Some(&rows), || {
        panic!("attested transport reuses its verified rows")
    })
    .unwrap()
    .unwrap();
    assert!(Arc::ptr_eq(&selected, &rows));
    for policy in [
        CapturePolicy::AggregateOnly,
        CapturePolicy::UnsafeUnvalidatedMetadata,
    ] {
        assert!(
            object_transport_rows_with(policy, Some(&rows), || {
                panic!("non-object policy must not acquire transport rows")
            })
            .unwrap()
            .is_none()
        );
    }
}

struct FakeObjectMap {
    rows: BTreeMap<u32, ObjectDescriptorWire>,
    order: Vec<u32>,
    frozen: bool,
    frozen_at_readback: Vec<bool>,
    fail_set: Option<u32>,
    fail_readbacks: usize,
    fail_freeze: bool,
}

impl FakeObjectMap {
    fn new() -> Self {
        Self {
            rows: BTreeMap::new(),
            order: Vec::new(),
            frozen: false,
            frozen_at_readback: Vec::new(),
            fail_set: None,
            fail_readbacks: 0,
            fail_freeze: false,
        }
    }

    fn set(map: &mut Self, index: u32, row: ObjectDescriptorWire) -> anyhow::Result<()> {
        if map.frozen {
            anyhow::bail!("frozen map rejects writes");
        }
        if Some(index) == map.fail_set {
            anyhow::bail!("injected set failure");
        }
        map.order.push(index);
        map.rows.insert(index, row);
        Ok(())
    }

    fn readback(map: &mut Self) -> anyhow::Result<Vec<ObjectDescriptorWire>> {
        if map.fail_readbacks > 0 {
            map.fail_readbacks -= 1;
            anyhow::bail!("injected readback failure");
        }
        map.frozen_at_readback.push(map.frozen);
        (0..105)
            .map(|index| {
                map.rows
                    .get(&index)
                    .copied()
                    .ok_or_else(|| anyhow::anyhow!("missing row {index}"))
            })
            .collect()
    }

    fn freeze(map: &mut Self) -> anyhow::Result<()> {
        if map.fail_freeze {
            anyhow::bail!("injected freeze failure");
        }
        map.frozen = true;
        Ok(())
    }
}

#[test]
fn object_producer_publication_reads_freezes_and_rechecks_same_state() {
    let domain = NativeDomainId::mint();
    let proof = publish_and_freeze_object_descriptors_with(
        FakeObjectMap::new(),
        domain,
        FakeObjectMap::set,
        FakeObjectMap::readback,
        FakeObjectMap::freeze,
    )
    .unwrap();
    assert_eq!(proof.rows, publish_object_descriptors());
    assert_eq!(proof.domain, domain);
    assert_eq!(proof.state.order, (0..105).collect::<Vec<_>>());
    assert_eq!(proof.state.frozen_at_readback, vec![false, true]);
    assert!(proof.state.frozen);
}

#[test]
fn object_custody_publication_encodes_canonical_rows() {
    use super::object_descriptor_row_bytes;
    use p11scope_ebpf_common::object_wire::{
        OBJECT_ACTION_DESTROY, OBJECT_GUARD_NAMED, verify_object_descriptors,
    };
    let rows = publish_object_descriptors();
    assert!(verify_object_descriptors(&rows));
    assert_eq!(rows.len(), 105);
    for (index, row) in rows.iter().enumerate() {
        let bytes = object_descriptor_row_bytes(row);
        assert_eq!(
            u32::from_le_bytes(bytes[0..4].try_into().unwrap()),
            row.function,
            "row {index} function"
        );
        assert_eq!(&bytes[4..6], &row.input_args, "row {index} inputs");
        assert_eq!(&bytes[6..8], &row.result_args, "row {index} results");
        assert_eq!(&bytes[8..12], &row.template_args, "row {index} template");
        assert_eq!(bytes[12], row.find_capacity_arg, "row {index} capacity");
        assert_eq!(bytes[13], row.find_count_arg, "row {index} count");
        assert_eq!(bytes[14], row.action, "row {index} action");
        assert_eq!(bytes[15], row.guard, "row {index} guard");
    }
    assert_eq!(rows[0], none_object_wire());
    assert_eq!(object_descriptor_row_bytes(&rows[0])[14..], [0, 0]);
    assert_eq!(rows[23].function, 22);
    assert_eq!(rows[23].action, OBJECT_ACTION_DESTROY);
    assert_eq!(rows[23].guard, OBJECT_GUARD_NAMED);
}

#[test]
fn object_producer_publication_stops_at_each_io_failure() {
    for fail_at in [0, 57, 104] {
        let mut map = FakeObjectMap::new();
        map.fail_set = Some(fail_at);
        let result = publish_and_freeze_object_descriptors_with(
            map,
            NativeDomainId::mint(),
            FakeObjectMap::set,
            FakeObjectMap::readback,
            FakeObjectMap::freeze,
        );
        assert!(
            matches!(result, Err(SemanticRefusal::Descriptor)),
            "set failure at {fail_at} refuses"
        );
    }
    let mut map = FakeObjectMap::new();
    map.fail_readbacks = 1;
    let result = publish_and_freeze_object_descriptors_with(
        map,
        NativeDomainId::mint(),
        FakeObjectMap::set,
        FakeObjectMap::readback,
        FakeObjectMap::freeze,
    );
    assert!(matches!(result, Err(SemanticRefusal::Descriptor)));
    let mut calls = 0;
    let result = publish_and_freeze_object_descriptors_with(
        FakeObjectMap::new(),
        NativeDomainId::mint(),
        FakeObjectMap::set,
        |map: &mut FakeObjectMap| {
            calls += 1;
            if calls == 2 {
                return Err(anyhow::anyhow!("second readback fails"));
            }
            FakeObjectMap::readback(map)
        },
        FakeObjectMap::freeze,
    );
    assert!(matches!(result, Err(SemanticRefusal::Descriptor)));
    let mut map = FakeObjectMap::new();
    map.fail_freeze = true;
    let result = publish_and_freeze_object_descriptors_with(
        map,
        NativeDomainId::mint(),
        FakeObjectMap::set,
        FakeObjectMap::readback,
        FakeObjectMap::freeze,
    );
    assert!(matches!(result, Err(SemanticRefusal::Descriptor)));
}

#[test]
fn object_producer_publication_refuses_every_inexact_table() {
    fn published() -> FakeObjectMap {
        let mut map = FakeObjectMap::new();
        for (index, row) in publish_object_descriptors().iter().copied().enumerate() {
            FakeObjectMap::set(&mut map, index as u32, row).unwrap();
        }
        map
    }
    let canonical = publish_object_descriptors().to_vec();
    let mut swapped = canonical.clone();
    swapped.swap(21, 22);
    let mut altered_eligible = canonical.clone();
    altered_eligible[21].action = OBJECT_ACTION_COPY;
    let mut altered_none = canonical.clone();
    altered_none[5].action = OBJECT_ACTION_ACCESS;
    let short = canonical[..104].to_vec();
    let mut long = canonical.clone();
    long.push(none_object_wire());
    let cases: Vec<(&str, Vec<ObjectDescriptorWire>)> = vec![
        ("swapped", swapped),
        ("altered eligible", altered_eligible),
        ("altered NONE", altered_none),
        ("short", short),
        ("long", long),
        ("blank", vec![none_object_wire(); 105]),
        ("empty", Vec::new()),
    ];
    for (label, table) in cases {
        let result = publish_and_freeze_object_descriptors_with(
            published(),
            NativeDomainId::mint(),
            FakeObjectMap::set,
            |_: &mut FakeObjectMap| Ok(table.clone()),
            FakeObjectMap::freeze,
        );
        assert!(
            matches!(result, Err(SemanticRefusal::Descriptor)),
            "{label} readback refuses"
        );
    }
    // A corrupting write path refuses against an honest readback.
    let result = publish_and_freeze_object_descriptors_with(
        FakeObjectMap::new(),
        NativeDomainId::mint(),
        |map: &mut FakeObjectMap, index, mut row| {
            if index == 21 {
                row.action = OBJECT_ACTION_COPY;
            }
            FakeObjectMap::set(map, index, row)
        },
        FakeObjectMap::readback,
        FakeObjectMap::freeze,
    );
    assert!(matches!(result, Err(SemanticRefusal::Descriptor)));
}

#[test]
fn backport_multi_sections_parse_for_uprobe_twins() {
    use std::str::FromStr as _;
    for section in [
        "uprobe/p11_entry",
        "uprobe.s/p11_entry",
        "uprobe.multi/p11_entry",
        "uprobe.multi.s/p11_entry",
        "uretprobe/p11_return",
        "uretprobe.s/p11_return",
        "uretprobe.multi/p11_return",
        "uretprobe.multi.s/p11_return",
    ] {
        assert!(
            aya_obj::ProgramSection::from_str(section).is_ok(),
            "{section} must parse"
        );
    }
}

#[test]
fn backport_multi_flag_set_only_for_multi_sections() {
    use aya_obj::ProgramSection;
    use std::str::FromStr as _;
    for (section, sleepable, multi, ret) in [
        ("uprobe/p11_entry", false, false, false),
        ("uprobe.s/p11_entry", true, false, false),
        ("uprobe.multi/p11_entry", false, true, false),
        ("uprobe.multi.s/p11_entry", true, true, false),
        ("uretprobe/p11_return", false, false, true),
        ("uretprobe.s/p11_return", true, false, true),
        ("uretprobe.multi/p11_return", false, true, true),
        ("uretprobe.multi.s/p11_return", true, true, true),
    ] {
        let parsed = ProgramSection::from_str(section).unwrap();
        let (actual_sleepable, actual_multi, actual_ret) = match parsed {
            ProgramSection::UProbe {
                sleepable, multi, ..
            } => (sleepable, multi, false),
            ProgramSection::URetProbe {
                sleepable, multi, ..
            } => (sleepable, multi, true),
            _ => panic!("{section} parsed as {parsed:?}"),
        };
        assert_eq!(
            (actual_sleepable, actual_multi, actual_ret),
            (sleepable, multi, ret),
            "{section}"
        );
    }
}

#[test]
fn backend_selection_parses_the_three_documented_values() {
    use super::BackendSelection;
    assert_eq!(
        BackendSelection::from_cli("auto").unwrap(),
        BackendSelection::Auto
    );
    assert_eq!(
        BackendSelection::from_cli("multi").unwrap(),
        BackendSelection::Multi
    );
    assert_eq!(
        BackendSelection::from_cli("singles").unwrap(),
        BackendSelection::Singles
    );
    assert_eq!(BackendSelection::default(), BackendSelection::Auto);
    for bad in ["", "MULTI", "uprobe-multi", "per-offset", "multi "] {
        assert!(
            BackendSelection::from_cli(bad).is_err(),
            "{bad:?} must be rejected"
        );
    }
}

#[test]
fn multi_links_name_the_pid_target_and_pid_zero_only_scope_wide() {
    // DR-CLASSIC-PID0: a PID-scoped uprobe-multi link names the target
    // (never pid 0); cgroup and system scope stay pid-wide behind the
    // in-BPF scope gate.
    use aya::programs::uprobe::UProbeScope;
    let target = std::num::NonZeroU32::new(4242).unwrap();
    assert_eq!(super::multi_link_pid(UProbeScope::OneProcess(target)), 4242);
    assert_eq!(super::multi_link_pid(UProbeScope::AllProcesses), 0);
}

#[test]
fn only_static_endpoint_twins_and_pair_continuation_take_the_multi_load_flag() {
    use super::AttachBackend;
    use super::loads_with_multi_flag;
    for program in [
        "p11_return",
        "p11_entry",
        "p11_entry_ia32",
        "p11_entry_template",
        "p11_entry_template_types",
        "p11_entry_template_pair",
        "p11_entry_template_second",
    ] {
        for dynamic_multi in [false, true] {
            assert!(
                loads_with_multi_flag(AttachBackend::Multi, program, dynamic_multi),
                "{program} must load with the multi flag (dynamic_multi={dynamic_multi})"
            );
            assert!(
                !loads_with_multi_flag(AttachBackend::Singles, program, dynamic_multi),
                "{program} must load plain under singles"
            );
        }
    }
    for program in ["sched_process_exec", "task_newtask", "no_such_program"] {
        for dynamic_multi in [false, true] {
            assert!(
                !loads_with_multi_flag(AttachBackend::Multi, program, dynamic_multi),
                "{program} must stay plain (lifecycle/worker/unknown)"
            );
            assert!(
                !loads_with_multi_flag(AttachBackend::Singles, program, dynamic_multi),
                "{program} must stay plain under singles"
            );
        }
    }
}

/// Dynamic (loader/export) probes load multi exactly when their attach
/// goes through links: multi backend plus a proven kernel pid filter.
/// The load flag and the attach path read the one `dynamic_multi`
/// decision, so a 48-loaded program can never meet a perf attach. The
/// interface worker rides along: it shares TAIL_CALLS with the hooks,
/// and one array keeps one attach type (CVE-2025-40123).
#[test]
fn proven_dynamic_probes_take_the_multi_load_flag() {
    use super::AttachBackend;
    use super::{dynamic_multi_links, loads_with_multi_flag};
    assert!(dynamic_multi_links(AttachBackend::Multi, true));
    assert!(!dynamic_multi_links(AttachBackend::Multi, false));
    assert!(!dynamic_multi_links(AttachBackend::Singles, true));
    assert!(!dynamic_multi_links(AttachBackend::Singles, false));
    for program in [
        "dl_debug_state",
        "function_list_entry",
        "function_list_return",
        "interface_list_entry",
        "interface_list_return",
        "interface_entry",
        "interface_return",
        "interface_list_worker",
    ] {
        assert!(
            loads_with_multi_flag(AttachBackend::Multi, program, true),
            "{program} must load multi with a proven pid filter"
        );
        assert!(
            !loads_with_multi_flag(AttachBackend::Multi, program, false),
            "{program} must load plain without a proven pid filter"
        );
        assert!(
            !loads_with_multi_flag(AttachBackend::Singles, program, true),
            "{program} must load plain under singles"
        );
    }
}

#[test]
fn static_probe_side_routes_entry_variants_and_return() {
    use super::ProbeSide;
    use super::static_probe_side;
    assert_eq!(static_probe_side("p11_return"), Some(ProbeSide::Return));
    for program in [
        "p11_entry",
        "p11_entry_ia32",
        "p11_entry_template",
        "p11_entry_template_types",
        "p11_entry_template_pair",
    ] {
        assert_eq!(static_probe_side(program), Some(ProbeSide::Entry));
    }
    assert_eq!(static_probe_side("task_newtask"), None);
    // The continuation loads with its caller's attach type but is never
    // attached: it is only installed into PAIR_CALLS.
    assert_eq!(static_probe_side("p11_entry_template_second"), None);
}

#[test]
fn journal_pair_resolves_journal_probe_sides() {
    use super::ProbeSide;
    use super::static_probe_side;
    // The journal pair routes like the ordinary pair it replaces: the
    // return root owns return links, the entry root owns entry links.
    // Until these arms exist journal attach resolves ordinary names.
    assert_eq!(
        static_probe_side("p11_return_journal"),
        Some(ProbeSide::Return)
    );
    assert_eq!(
        static_probe_side("p11_entry_journal"),
        Some(ProbeSide::Entry)
    );
    // The length pair routes identically (v0.8.0 keymeta Task 2):
    // singles substitution and multi grouping resolve both roots.
    assert_eq!(
        static_probe_side("p11_return_journal_length"),
        Some(ProbeSide::Return)
    );
    assert_eq!(
        static_probe_side("p11_entry_journal_length"),
        Some(ProbeSide::Entry)
    );
    assert_eq!(
        super::static_endpoint("p11_return_journal", 7),
        Some((7, ProbeSide::Return))
    );
    assert_eq!(
        super::static_endpoint("p11_entry_journal", 7),
        Some((7, ProbeSide::Entry))
    );
}

#[test]
fn journal_pair_takes_the_multi_load_flag() {
    use super::AttachBackend;
    use super::loads_with_multi_flag;
    // The journal twins load with expected_attach_type=48 under multi so
    // one program can own the group's return/entry links, exactly like
    // the ordinary static endpoint twins they replace. The length twins
    // (keymeta Task 2) load multi beside the base pair under the same
    // STACK_GUARD rule.
    for program in [
        "p11_entry_journal",
        "p11_return_journal",
        "p11_entry_journal_length",
        "p11_return_journal_length",
    ] {
        for dynamic_multi in [false, true] {
            assert!(
                loads_with_multi_flag(AttachBackend::Multi, program, dynamic_multi),
                "{program} must load with the multi flag"
            );
            assert!(
                !loads_with_multi_flag(AttachBackend::Singles, program, dynamic_multi),
                "{program} must load plain under singles"
            );
        }
    }
}

#[test]
fn journal_naming_covers_rebuild_and_diagnostic_sites() {
    // The group rebuild regroups survivors through the roots-aware
    // grouping with the session's journal selection and resolves the
    // journal return fd on journal sessions; the two reexec-diagnostic
    // phase maps classify the journal return as a return. All three
    // sites need live Sessions, so this pins them in source.
    let production = crate::test_support::split_sources::production("src/attach.rs");
    fn body<'a>(production: &'a str, open: &str, close: &str) -> &'a str {
        let start = production
            .find(open)
            .unwrap_or_else(|| panic!("{open} present"));
        let end = production[start..]
            .find(close)
            .unwrap_or_else(|| panic!("{close} follows {open}"));
        &production[start..start + end]
    }
    let rebuild = body(
        production,
        "fn rebuild_affected_groups(",
        "pub fn detach_producers(",
    );
    assert!(
        rebuild.contains("self.journal"),
        "the rebuild regroups with the session's journal selection"
    );
    assert!(
        rebuild.contains("self.key_sizes"),
        "the rebuild regroups with the session's length selection"
    );
    assert!(
        rebuild.contains("group.return_program"),
        "the rebuild resolves per-group return fds (length groups take the length return)"
    );
    let attach = body(
        production,
        "pub(crate) fn attach_targets(",
        "pub fn downgrade_in_place(",
    );
    assert!(
        attach.contains("p11_return_journal"),
        "the attach diagnostic phase classifies the journal return"
    );
    let detach = body(
        production,
        "fn detach_link(",
        "pub(crate) fn attachment_revision(",
    );
    assert!(
        detach.contains("p11_return_journal"),
        "the detach diagnostic phase classifies the journal return"
    );
    // Non-vacuity: moving a window's marker lines into the
    // following item must empty the window. The paste site is a
    // fixed source location (inside the follower's body, found
    // by the follower's own signature over the whole source),
    // deliberately never derived from the end sentinel under
    // test: if the sentinel is widened past the follower, the
    // site falls inside the window and the move stops killing.
    // One planted move per window, plus a boundary proof that
    // the window ends before the follower.
    for (open, close, marker, follower) in [
        (
            "fn rebuild_affected_groups(",
            "pub fn detach_producers(",
            "self.journal",
            "pub fn detach_producers(",
        ),
        (
            "pub(crate) fn attach_targets(",
            "pub fn downgrade_in_place(",
            "p11_return_journal",
            "pub fn downgrade_in_place(",
        ),
        (
            "fn detach_link(",
            "pub(crate) fn attachment_revision(",
            "p11_return_journal",
            "pub(crate) fn attachment_revision(",
        ),
    ] {
        let start = production.find(open).unwrap();
        let end = start + production[start..].find(close).unwrap();
        let window = &production[start..end];
        assert!(
            !window.contains(follower),
            "the {open:?} window must end before {follower:?}"
        );
        let follower_at = production.find(follower).unwrap();
        assert!(
            follower_at >= end,
            "the {open:?} paste site must sit at or past the window end"
        );
        let paste = production[follower_at..].find('{').unwrap() + follower_at + 1;
        let moved: Vec<&str> = window.lines().filter(|l| l.contains(marker)).collect();
        assert!(!moved.is_empty(), "marker present in the {open:?} window");
        let kept: Vec<&str> = window.lines().filter(|l| !l.contains(marker)).collect();
        let mut mutant = String::new();
        mutant.push_str(&production[..start]);
        mutant.push_str(&kept.join("\n"));
        mutant.push_str(&production[end..paste]);
        mutant.push_str(&moved.join("\n"));
        mutant.push('\n');
        mutant.push_str(&production[paste..]);
        assert!(
            !body(&mutant, open, close).contains(marker),
            "a marker moved into the follower must leave the window"
        );
    }
}

/// DR-CLASSIC-PID0: the classic backend follows functional probes:
/// PID scope takes uprobe-multi only where the pid-filter probe proves
/// the kernel filter, else per-offset links with its reason (auto) or a
/// refusal (forced multi); other scopes follow the multi probe; forced
/// singles probes nothing.
#[test]
fn backend_selection_follows_the_probes_never_the_kernel_version() {
    use super::{AttachBackend, BackendSelection, SessionBackend, select_session_backend};
    let ok = || Ok(());
    let refused = |reason: &'static str| move || Err(reason.to_string());
    let never = || -> std::result::Result<(), String> { panic!("probed") };
    let pick = |backend, fallback: Option<&str>| SessionBackend {
        backend,
        fallback: fallback.map(str::to_string),
    };
    // Singles: no probe at all.
    for pid_scope in [false, true] {
        assert_eq!(
            select_session_backend(BackendSelection::Singles, pid_scope, never, never).unwrap(),
            pick(AttachBackend::Singles, None)
        );
    }
    // PID scope: the pid-filter probe alone decides.
    assert_eq!(
        select_session_backend(BackendSelection::Auto, true, never, ok).unwrap(),
        pick(AttachBackend::Multi, None)
    );
    let fallback =
        select_session_backend(BackendSelection::Auto, true, never, refused("own=1")).unwrap();
    assert_eq!(fallback.backend, AttachBackend::Singles);
    assert!(
        fallback
            .fallback
            .as_deref()
            .is_some_and(|reason| reason.contains("pid filter") && reason.contains("own=1")),
        "{fallback:?}"
    );
    assert_eq!(
        select_session_backend(BackendSelection::Multi, true, never, ok).unwrap(),
        pick(AttachBackend::Multi, None)
    );
    let forced = select_session_backend(BackendSelection::Multi, true, never, refused("EINVAL"))
        .unwrap_err()
        .to_string();
    assert!(
        forced.contains("pid filter") && forced.contains("EINVAL"),
        "{forced}"
    );
    // Other scopes: the multi probe decides auto; forced multi attempts.
    assert_eq!(
        select_session_backend(BackendSelection::Auto, false, ok, never).unwrap(),
        pick(AttachBackend::Multi, None)
    );
    let fallback =
        select_session_backend(BackendSelection::Auto, false, refused("EINVAL"), never).unwrap();
    assert_eq!(fallback.backend, AttachBackend::Singles);
    assert!(
        fallback
            .fallback
            .as_deref()
            .is_some_and(|reason| reason.contains("functional probe") && reason.contains("EINVAL")),
        "{fallback:?}"
    );
    assert_eq!(
        select_session_backend(BackendSelection::Multi, false, never, never).unwrap(),
        pick(AttachBackend::Multi, None)
    );
}

#[test]
fn detach_wall_time_is_measured_in_whole_milliseconds() {
    let now = std::time::Instant::now();
    assert_eq!(super::detach_wall_ms_since(now), 0);
    let past = now - std::time::Duration::from_millis(61_234);
    assert_eq!(super::detach_wall_ms_since(past), 61_234);
}

#[test]
fn empty_detach_keeps_the_real_teardown_time() {
    // The `60e7500` retention: the post-publication detach closes the
    // real links, then any later detach finds no links and must not
    // overwrite the real teardown's time with ~0 ms.
    assert_eq!(super::record_detach_wall_ms(0, true, 120), 120);
    assert_eq!(super::record_detach_wall_ms(120, false, 0), 120);
}

#[test]
fn owner_limit_uses_exact_loaded_start_shape() {
    for (capacity, limit) in [(16_384, 16_448), (1, 65)] {
        let actual = map_metadata(MapType::Hash, 16, 288, capacity, 0);
        assert_eq!(owner_limit_for_start(actual).unwrap(), limit);
        for bad in [
            ExactMapMetadata {
                map_type: MapType::Array,
                ..actual
            },
            ExactMapMetadata {
                key_size: 17,
                ..actual
            },
            ExactMapMetadata {
                value_size: 289,
                ..actual
            },
            ExactMapMetadata {
                max_entries: 2,
                ..actual
            },
            ExactMapMetadata { flags: 1, ..actual },
        ] {
            assert!(owner_limit_for_start(bad).is_err());
        }
    }
}
#[test]
fn identity_metadata_matches_embedded_native_objects() {
    let detailed = aya_obj::Object::parse(crate::EBPF_OBJECT).unwrap();
    for (name, expected) in IDENTITY_MAPS {
        let actual = detailed.maps.get(name).unwrap();
        assert_eq!(actual.map_type(), expected.map_type as u32, "{name} type");
        assert_eq!(actual.key_size(), expected.key_size, "{name} key");
        assert_eq!(actual.value_size(), expected.value_size, "{name} value");
        assert_eq!(actual.max_entries(), expected.max_entries, "{name} entries");
        assert_eq!(actual.map_flags(), expected.flags, "{name} flags");
    }
    let (_, detailed_owner) = IDENTITY_MAPS
        .iter()
        .find(|(name, _)| *name == "THREAD_OWNER")
        .unwrap();
    for bytes in [
        crate::EBPF_INVENTORY_OBJECT,
        crate::EBPF_INVENTORY_CALLERS_OBJECT,
    ] {
        let inventory = aya_obj::Object::parse(bytes).unwrap();
        let owner = inventory.maps.get("THREAD_OWNER").unwrap();
        assert_eq!(owner.value_size(), 544);
        let actual = map_metadata(
            MapType::TaskStorage,
            owner.key_size(),
            owner.value_size(),
            owner.max_entries(),
            owner.map_flags(),
        );
        assert!(compare_map_metadata("THREAD_OWNER", actual, *detailed_owner).is_err());
    }
}

#[test]
fn identity_metadata_checks_every_tuple_field() {
    for (name, expected) in IDENTITY_MAPS {
        compare_map_metadata(name, expected, expected).unwrap();
        for actual in [
            ExactMapMetadata {
                map_type: MapType::Hash,
                ..expected
            },
            ExactMapMetadata {
                key_size: expected.key_size + 1,
                ..expected
            },
            ExactMapMetadata {
                value_size: expected.value_size + 1,
                ..expected
            },
            ExactMapMetadata {
                max_entries: expected.max_entries + 1,
                ..expected
            },
            ExactMapMetadata {
                flags: expected.flags ^ 1,
                ..expected
            },
        ] {
            assert!(
                compare_map_metadata(name, actual, expected).is_err(),
                "{name}: {actual:?}"
            );
        }
    }
}

#[test]
fn stop_gate_validation_rejects_wrong_type_flags_or_width() {
    let expected = map_metadata(MapType::Array, 4, 8, 1, BPF_F_MMAPABLE);
    compare_map_metadata("STOP_GATE", expected, expected).unwrap();
    for actual in [
        map_metadata(MapType::Hash, 4, 8, 1, BPF_F_MMAPABLE),
        map_metadata(MapType::Array, 4, 8, 1, 0),
        map_metadata(MapType::Array, 4, 4, 1, BPF_F_MMAPABLE),
        map_metadata(MapType::Array, 4, 8, 2, BPF_F_MMAPABLE),
    ] {
        assert!(
            compare_map_metadata("STOP_GATE", actual, expected).is_err(),
            "{actual:?}"
        );
    }
}

#[test]
fn identity_inventory_rejects_missing_extra_and_wrong_variants() {
    let bank_a = [
        ("TASK_COOKIE", true),
        ("THREAD_OWNER", true),
        ("ROOT_AFFILIATION", true),
        ("COOKIE_CTL", false),
        ("OWNER_CTL", false),
        ("ROOT_CTL", false),
    ];
    // Both arms hold in every build: a gate-1 object requires the
    // second ticket bank on top of the bank-A set, while a gate-0
    // object (counter, inventory, journal, or any default object)
    // refuses it as an unexpected gate-1 map.
    for gate in [false, true] {
        let valid: Vec<(&str, bool)> = if gate {
            bank_a
                .into_iter()
                .chain([("TASK_COOKIE_B", true)])
                .collect()
        } else {
            bank_a.into_iter().collect()
        };
        validate_identity_inventory(valid.iter().copied(), gate).unwrap();
        let mut covered = 0;
        for index in 0..valid.len() {
            if !valid[index].1 {
                continue;
            }
            covered += 1;
            assert!(
                validate_identity_inventory(
                    valid
                        .iter()
                        .copied()
                        .enumerate()
                        .filter_map(|(i, v)| (i != index).then_some(v)),
                    gate,
                )
                .is_err()
            );
            let mut wrong = valid.clone();
            wrong[index].1 = false;
            assert!(validate_identity_inventory(wrong.into_iter(), gate).is_err());
        }
        assert_eq!(covered, if gate { 4 } else { 3 });
        for extra in ["OTHER", "COOKIE_CTL", "OWNER_CTL", "ROOT_CTL"] {
            assert!(
                validate_identity_inventory(valid.iter().copied().chain([(extra, true)]), gate)
                    .is_err()
            );
        }
        if gate {
            // The bank-A set alone is incomplete for a gate-1 object.
            assert!(validate_identity_inventory(bank_a.into_iter(), gate).is_err());
        } else {
            // Gate-0 objects refuse the bank-B map as unexpected.
            assert!(
                validate_identity_inventory(
                    valid.iter().copied().chain([("TASK_COOKIE_B", true)]),
                    gate
                )
                .is_err()
            );
        }
    }
}

#[test]
fn gate1_task_storage_inventory_is_accepted() {
    // A gate-1 Detailed object carries TASK_COOKIE_B beside the three
    // base task-storage maps; the preflight must accept that inventory.
    // Today it refuses with `unexpected Unsupported map TASK_COOKIE_B`,
    // which blocks every gate-1 load at doctor preflight.
    let gate1 = [
        ("TASK_COOKIE", true),
        ("THREAD_OWNER", true),
        ("ROOT_AFFILIATION", true),
        ("TASK_COOKIE_B", true),
        ("COOKIE_CTL", false),
        ("COOKIE_CTL_B", false),
        ("IMAGE_BANK_SELECT", false),
        ("LOADER_GATE", false),
        ("LOADER_GATE_CTL", false),
        ("LOADER_GATE_ACK", false),
        ("OWNER_CTL", false),
        ("ROOT_CTL", false),
    ];
    validate_identity_inventory(gate1.into_iter(), true).unwrap();
}

#[test]
fn gate0_inventory_refuses_gate1_task_storage() {
    // The same bank-B map is refused in a gate-0 inventory: a gate-0
    // build must never silently accept gate-1 bytes.
    let gate1 = [
        ("TASK_COOKIE", true),
        ("THREAD_OWNER", true),
        ("ROOT_AFFILIATION", true),
        ("TASK_COOKIE_B", true),
        ("COOKIE_CTL", false),
        ("OWNER_CTL", false),
        ("ROOT_CTL", false),
    ];
    let error = validate_identity_inventory(gate1.into_iter(), false).unwrap_err();
    assert!(
        error.to_string().contains("TASK_COOKIE_B"),
        "the refusal must name the map: {error:?}"
    );
}

#[test]
fn gate0_inventory_refuses_every_gate1_array_map() {
    // Every gate-1 Array map is refused in a gate-0 inventory, in
    // either variant: a gate-0 build must never silently accept
    // gate-1 bytes, even without the bank task storage beside them.
    let base = [
        ("TASK_COOKIE", true),
        ("THREAD_OWNER", true),
        ("ROOT_AFFILIATION", true),
        ("COOKIE_CTL", false),
        ("OWNER_CTL", false),
        ("ROOT_CTL", false),
    ];
    for name in [
        "COOKIE_CTL_B",
        "IMAGE_BANK_SELECT",
        "LOADER_GATE",
        "LOADER_GATE_CTL",
        "LOADER_GATE_ACK",
    ] {
        for unsupported in [false, true] {
            let error =
                validate_identity_inventory(base.into_iter().chain([(name, unsupported)]), false)
                    .unwrap_err();
            assert!(
                error.to_string().contains(name),
                "the refusal must name {name}: {error:?}"
            );
        }
    }
}

#[test]
fn gate1_inventory_accepts_every_gate1_array_map() {
    // Each gate-1 Array map is individually accepted in a gate-1
    // inventory: the gate-0 refusal above must not overreach.
    let base = [
        ("TASK_COOKIE", true),
        ("THREAD_OWNER", true),
        ("ROOT_AFFILIATION", true),
        ("TASK_COOKIE_B", true),
        ("COOKIE_CTL", false),
        ("OWNER_CTL", false),
        ("ROOT_CTL", false),
    ];
    for name in [
        "COOKIE_CTL_B",
        "IMAGE_BANK_SELECT",
        "LOADER_GATE",
        "LOADER_GATE_CTL",
        "LOADER_GATE_ACK",
    ] {
        validate_identity_inventory(base.into_iter().chain([(name, false)]), true).unwrap();
    }
}

#[test]
fn gate_inventory_refuses_missing_gate1_task_storage() {
    // A gate-1 Detailed object without its required bank map is
    // refused: the gate Array maps are present but TASK_COOKIE_B is
    // missing. (Counter-shaped inventories take gate=false via
    // identity_gate_required and are accepted; see below.)
    let no_bank = [
        ("TASK_COOKIE", true),
        ("THREAD_OWNER", true),
        ("ROOT_AFFILIATION", true),
        ("COOKIE_CTL", false),
        ("COOKIE_CTL_B", false),
        ("IMAGE_BANK_SELECT", false),
        ("LOADER_GATE", false),
        ("LOADER_GATE_CTL", false),
        ("LOADER_GATE_ACK", false),
        ("OWNER_CTL", false),
        ("ROOT_CTL", false),
    ];
    let error = validate_identity_inventory(no_bank.into_iter(), true).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("missing required task-storage maps"),
        "a gate-1 Detailed object without TASK_COOKIE_B is refused: {error:?}"
    );
}

#[test]
fn gate1_counter_inventory_is_accepted() {
    // C1: counter objects never carry the gate maps, so a gate-1
    // build requires no gate for them. Before the per-object fix,
    // counter sessions validated with gate=true and refused here.
    let counter = [
        ("TASK_COOKIE", true),
        ("THREAD_OWNER", true),
        ("ROOT_AFFILIATION", true),
        ("COOKIE_CTL", false),
        ("OWNER_CTL", false),
        ("ROOT_CTL", false),
    ];
    validate_identity_inventory(counter.into_iter(), identity_gate_required(true)).unwrap();
}

#[test]
fn identity_gate_is_required_per_object() {
    // Only Detailed/journal objects take the build's gate flag;
    // counter objects never require it, in either build flavour.
    assert!(!identity_gate_required(true));
    assert_eq!(identity_gate_required(false), LOADER_GATE_BUILD);
}

#[test]
fn gate_preparation_refuses_each_missing_array_map() {
    // `prepare_identity` names the missing gate map: each of the
    // five Array gate maps is refused when absent from a gate-1
    // object, while the complete set passes presence.
    let full = [
        "TASK_COOKIE_B",
        "COOKIE_CTL_B",
        "IMAGE_BANK_SELECT",
        "LOADER_GATE",
        "LOADER_GATE_CTL",
        "LOADER_GATE_ACK",
    ];
    validate_gate_map_presence(full.into_iter()).unwrap();
    for missing in [
        "COOKIE_CTL_B",
        "IMAGE_BANK_SELECT",
        "LOADER_GATE",
        "LOADER_GATE_CTL",
        "LOADER_GATE_ACK",
    ] {
        let error = validate_gate_map_presence(full.into_iter().filter(|name| *name != missing))
            .unwrap_err();
        assert!(
            error.to_string().contains(missing),
            "the refusal must name {missing}: {error:?}"
        );
    }
}

#[test]
fn gate_inventory_refuses_wrong_variant_gate1_task_storage() {
    // Bank task storage must be an Unsupported map, like its twin.
    let wrong_variant = [
        ("TASK_COOKIE", true),
        ("THREAD_OWNER", true),
        ("ROOT_AFFILIATION", true),
        ("TASK_COOKIE_B", false),
        ("COOKIE_CTL", false),
        ("OWNER_CTL", false),
        ("ROOT_CTL", false),
    ];
    let error = validate_identity_inventory(wrong_variant.into_iter(), true).unwrap_err();
    assert!(
        error.to_string().contains("TASK_COOKIE_B"),
        "the refusal must name the map: {error:?}"
    );
}

#[test]
fn identity_map_routing_covers_both_tables() {
    // freeze_map routes identity names to the identity validator and
    // every other name to the policy validator. A gate name routed to
    // the policy side refuses live bank task storage (Fedora root
    // cell); a policy name routed to the identity side would skip its
    // own contract.
    for name in [
        "TASK_COOKIE",
        "THREAD_OWNER",
        "ROOT_AFFILIATION",
        "COOKIE_CTL",
        "OWNER_CTL",
        "ROOT_CTL",
        "TASK_COOKIE_B",
        "COOKIE_CTL_B",
        "IMAGE_BANK_SELECT",
        "LOADER_GATE",
        "LOADER_GATE_CTL",
        "LOADER_GATE_ACK",
    ] {
        assert!(
            super::is_identity_map(name),
            "{name} must route to identity"
        );
    }
    for name in ["CONFIG", "PROC_EPOCH", "OTHER"] {
        assert!(!super::is_identity_map(name), "{name} must route to policy");
    }
}

#[test]
fn gate_identity_table_names_exactly_the_gate1_maps() {
    // The preflight pins every map a gate-1 Detailed object adds: no
    // more, no fewer. Membership only; prepare order is unconstrained.
    let mut names: Vec<&str> = super::GATE_IDENTITY_MAPS
        .iter()
        .map(|(name, _)| *name)
        .collect();
    names.sort_unstable();
    assert_eq!(
        names,
        [
            "COOKIE_CTL_B",
            "IMAGE_BANK_SELECT",
            "LOADER_GATE",
            "LOADER_GATE_ACK",
            "LOADER_GATE_CTL",
            "TASK_COOKIE_B",
        ]
    );
}

#[test]
fn gate_identity_metadata_checks_every_tuple_field() {
    // Wrong metadata on any gate-1 map refuses, field by field.
    for (name, expected) in super::GATE_IDENTITY_MAPS {
        compare_map_metadata(name, expected, expected).unwrap();
        for actual in [
            ExactMapMetadata {
                map_type: MapType::Hash,
                ..expected
            },
            ExactMapMetadata {
                key_size: expected.key_size + 1,
                ..expected
            },
            ExactMapMetadata {
                value_size: expected.value_size + 1,
                ..expected
            },
            ExactMapMetadata {
                max_entries: expected.max_entries + 1,
                ..expected
            },
            ExactMapMetadata {
                flags: expected.flags ^ 1,
                ..expected
            },
        ] {
            assert!(
                compare_map_metadata(name, actual, expected).is_err(),
                "{name}: {actual:?}"
            );
        }
    }
}

#[test]
fn gate_identity_metadata_matches_embedded_gate_object() {
    // The build flavor and the embedded Detailed bytes agree: gate-1
    // carries all five maps with exact metadata, gate-0 carries none.
    let detailed = aya_obj::Object::parse(crate::EBPF_OBJECT).unwrap();
    if super::LOADER_GATE_BUILD {
        for (name, expected) in super::GATE_IDENTITY_MAPS {
            let actual = detailed
                .maps
                .get(name)
                .unwrap_or_else(|| panic!("{name} missing from the gate-1 object"));
            assert_eq!(actual.map_type(), expected.map_type as u32, "{name} type");
            assert_eq!(actual.key_size(), expected.key_size, "{name} key");
            assert_eq!(actual.value_size(), expected.value_size, "{name} value");
            assert_eq!(actual.max_entries(), expected.max_entries, "{name} entries");
            assert_eq!(actual.map_flags(), expected.flags, "{name} flags");
        }
    } else {
        for (name, _) in super::GATE_IDENTITY_MAPS {
            assert!(
                !detailed.maps.contains_key(name),
                "{name} must be absent from the gate-0 object"
            );
        }
    }
}

#[test]
fn gate_maps_are_absent_from_inventory_objects() {
    // The gate wires Detailed only; inventory objects never carry it.
    for bytes in [
        crate::EBPF_INVENTORY_OBJECT,
        crate::EBPF_INVENTORY_CALLERS_OBJECT,
    ] {
        let inventory = aya_obj::Object::parse(bytes).unwrap();
        for (name, _) in super::GATE_IDENTITY_MAPS {
            assert!(
                !inventory.maps.contains_key(name),
                "{name} must be absent from inventory objects"
            );
        }
    }
}

#[cfg(p11scope_counter_objects)]
#[test]
fn gate_maps_are_absent_from_counter_objects() {
    // Counter flavors compile without the gate define; their objects
    // stay gate-free in every flavor of this build.
    for bytes in [
        crate::EBPF_COUNTER_COUNTS_OBJECT,
        crate::EBPF_COUNTER_TIMESTAMPS_OBJECT,
        crate::EBPF_COUNTER_LATENCY_OBJECT,
    ] {
        let counter = aya_obj::Object::parse(bytes).unwrap();
        for (name, _) in super::GATE_IDENTITY_MAPS {
            assert!(
                !counter.maps.contains_key(name),
                "{name} must be absent from counter objects"
            );
        }
    }
}

#[test]
fn loader_gate_build_matches_embedded_object() {
    // The build-time gate selection and the embedded Detailed bytes
    // agree: the select map exists exactly in gate-1 builds.
    let detailed = aya_obj::Object::parse(crate::EBPF_OBJECT).unwrap();
    assert_eq!(
        super::LOADER_GATE_BUILD,
        detailed.maps.contains_key("IMAGE_BANK_SELECT"),
        "gate selection must match the embedded object"
    );
}

#[ignore = "privileged: gate session binds live gate and bank cells"]
#[test]
fn gate_session_binds_live_gate_and_bank_cells() -> anyhow::Result<()> {
    // The doctor self-preflight session, kept alive to read the cells:
    // gate-1 exposes the published select word and gate control
    // (limit 256, format 2, zero counters) while bank B stays
    // unpublished; gate-0 exposes none, and both snapshot
    // mappings report their honest refusal.
    let session = super::Session::start_inner(
        &super::Scope::Pid(std::process::id()),
        super::CapturePolicy::Allowlisted,
        None,
        None,
        None,
        super::AttachBackend::Singles,
        None,
        None,
        None,
        false,
        false,
        super::host_stats_slots(),
    )?;
    if super::LOADER_GATE_BUILD {
        let select = session
            .image_bank_select()?
            .expect("gate-1 binds IMAGE_BANK_SELECT");
        assert_eq!(select.bank, 0);
        assert_eq!(select.prepared, [1, 0]);
        assert_eq!(select.cuts, 0);
        let gate = session
            .loader_gate_control()?
            .expect("gate-1 binds LOADER_GATE_CTL");
        assert_eq!(gate.limit, 256, "loader publishes the slot limit");
        assert_eq!(gate.format, 2, "loader publishes the row format");
        assert_eq!(gate.cutover, 0);
        assert_eq!(gate.admitted, 0);
        assert_eq!(gate.refusals, 0);
        assert_eq!(gate.retired, 0);
        assert_eq!(gate.reclaims, 0);
        assert_eq!(gate.retained, 0);
        assert_eq!(gate.retained_peak, 0);
        assert_eq!(gate.update_losses, 0);
        assert_eq!(gate.corrupt, 0);
        assert_eq!(gate.undecided, 0);
        let bank_b = session
            .bank_b_control()?
            .expect("gate-1 binds COOKIE_CTL_B");
        assert_eq!(
            bank_b.limit, 0,
            "bank B is unpublished before its preparation"
        );
        assert!(session.loader_gate_ack_map().is_some());
        assert_eq!(
            crate::metrics::loader_transitions(&session)?,
            Some(crate::metrics::LoaderTransitions::default()),
            "published gate control links zero totals"
        );
        assert!(
            crate::metrics::image_transitions(&session)?.is_none(),
            "unpublished bank B refuses honestly"
        );
    } else {
        assert!(session.image_bank_select()?.is_none());
        assert!(session.loader_gate_control()?.is_none());
        assert!(session.bank_b_control()?.is_none());
        assert!(session.loader_gate_ack_map().is_none());
        assert!(
            crate::metrics::loader_transitions(&session)?.is_none(),
            "gate-0 snapshots refuse honestly"
        );
        assert!(
            crate::metrics::image_transitions(&session)?.is_none(),
            "gate-0 snapshots refuse honestly"
        );
    }
    Ok(())
}

#[test]
fn embedded_object_identity_inventory_matches_build_selection() {
    // The doctor prepares identity from the real embedded Detailed
    // object: every task-storage map in it must be an accepted
    // identity map, or the load fails before any program runs. Aya
    // surfaces task-storage maps as Unsupported; mirror that
    // classification here without kernel syscalls.
    let detailed = aya_obj::Object::parse(crate::EBPF_OBJECT).unwrap();
    let unsupported = MapType::TaskStorage as u32;
    let inventory: Vec<(&str, bool)> = detailed
        .maps
        .iter()
        .map(|(name, map)| (name.as_str(), map.map_type() == unsupported))
        .collect();
    assert!(
        inventory.iter().any(|(name, _)| *name == "TASK_COOKIE"),
        "embedded object names no TASK_COOKIE"
    );
    // The preparation selects the bank-B steps from the object in
    // hand, mirroring prepare_identity; the embedded Detailed
    // bytes must agree with the build that embedded them.
    let banked = inventory.iter().any(|(name, _)| *name == "TASK_COOKIE_B");
    assert_eq!(
        banked, LOADER_GATE_BUILD,
        "embedded Detailed bank selection disagrees with the build"
    );
    validate_identity_inventory(inventory.into_iter(), banked)
        .expect("embedded identity inventory must validate");
}

#[test]
fn identity_preparation_stops_at_every_write_readback_and_freeze_failure() {
    let mut expected = Vec::new();
    prepare_identity_with(true, false, |step| {
        expected.push(step);
        Ok(())
    })
    .unwrap();
    assert_eq!(
        expected,
        &[
            IdentityPreparation::WriteCookie,
            IdentityPreparation::ReadCookie,
            IdentityPreparation::WriteOwner,
            IdentityPreparation::ReadOwner,
            IdentityPreparation::WriteRoot,
            IdentityPreparation::ReadRoot,
            IdentityPreparation::SeedRoot,
            IdentityPreparation::ReadSeed,
            IdentityPreparation::Freeze("TASK_COOKIE"),
            IdentityPreparation::Freeze("THREAD_OWNER"),
            IdentityPreparation::Freeze("ROOT_AFFILIATION"),
            IdentityPreparation::Freeze("COOKIE_CTL"),
            IdentityPreparation::Freeze("OWNER_CTL"),
            IdentityPreparation::Freeze("ROOT_CTL")
        ]
    );
    for fail in 0..expected.len() {
        let mut calls = Vec::new();
        let mut linked = false;
        let result = prepare_identity_with(true, false, |step| {
            calls.push(step);
            if calls.len() == fail + 1 {
                bail!("injected setup failure");
            }
            Ok(())
        })
        .map(|()| {
            linked = true;
        });
        assert!(result.is_err());
        assert!(!linked);
        assert_eq!(calls, expected[..=fail]);
    }

    let mut unowned = Vec::new();
    prepare_identity_with(false, false, |step| {
        unowned.push(step);
        Ok(())
    })
    .unwrap();
    assert!(!unowned.contains(&IdentityPreparation::SeedRoot));
    assert!(!unowned.contains(&IdentityPreparation::ReadSeed));
    assert!(
        unowned
            .iter()
            .position(|step| *step == IdentityPreparation::ReadRoot)
            .unwrap()
            < unowned
                .iter()
                .position(|step| *step == IdentityPreparation::Freeze("ROOT_CTL"))
                .unwrap()
    );
    for fail in 0..unowned.len() {
        let mut calls = Vec::new();
        let mut completed = false;
        let result = prepare_identity_with(false, false, |step| {
            calls.push(step);
            if calls.len() == fail + 1 {
                bail!("injected unowned setup failure");
            }
            Ok(())
        })
        .map(|()| {
            completed = true;
        });
        assert!(result.is_err());
        assert!(!completed);
        assert!(!calls.contains(&IdentityPreparation::SeedRoot));
        assert!(!calls.contains(&IdentityPreparation::ReadSeed));
        assert_eq!(calls, unowned[..=fail]);
    }
}

#[test]
fn initial_bank_select_publishes_bank_a_prepared() {
    // The bank-aware allocator refuses every identity until the select
    // word is published; the initial image is bank A prepared, zero
    // counts, zero incarnations. Every word is pinned: a wrong bank or
    // prepared bit would refuse or misroute all issuance.
    let select = super::initial_bank_select();
    assert_eq!(select.bank, 0);
    assert_eq!(select.prepared, [1, 0]);
    assert_eq!(select.cuts, 0);
    assert_eq!(select.refusals, 0);
    assert_eq!(select.incarnation, [0, 0]);
    assert_eq!(select.folded, [0, 0]);
    assert_eq!(select.folds, 0);
    assert_eq!(select.folded_issued, 0);
    assert_eq!(select.update_losses, 0);
}

#[test]
fn bank_select_readback_rejects_each_field_mismatch() {
    let expected = super::initial_bank_select();
    super::validate_bank_select_readback(expected, expected).unwrap();
    // Twelve u64 words; each one alone must fail the exact readback.
    for word in 0..12 {
        let mut actual = expected;
        let cell = match word {
            0 => &mut actual.bank,
            1 => &mut actual.prepared[0],
            2 => &mut actual.prepared[1],
            3 => &mut actual.cuts,
            4 => &mut actual.refusals,
            5 => &mut actual.incarnation[0],
            6 => &mut actual.incarnation[1],
            7 => &mut actual.folded[0],
            8 => &mut actual.folded[1],
            9 => &mut actual.folds,
            10 => &mut actual.folded_issued,
            _ => &mut actual.update_losses,
        };
        *cell = cell.wrapping_add(1);
        assert!(
            super::validate_bank_select_readback(expected, actual).is_err(),
            "word {word} must fail the readback"
        );
    }
}

#[test]
fn gate_preparation_publishes_bank_select_before_freeze() {
    // Gate-1 preparation writes the bank-A select image with an exact
    // readback, then freezes the bank task storage. The select word
    // itself stays unfrozen: bank-B preparation and the later
    // fold-claim cycle rewrite it from userspace.
    let mut expected = Vec::new();
    prepare_identity_with(true, true, |step| {
        expected.push(step);
        Ok(())
    })
    .unwrap();
    assert_eq!(
        expected,
        &[
            IdentityPreparation::WriteCookie,
            IdentityPreparation::ReadCookie,
            IdentityPreparation::WriteBankSelect,
            IdentityPreparation::ReadBankSelect,
            IdentityPreparation::WriteLoaderGate,
            IdentityPreparation::ReadLoaderGate,
            IdentityPreparation::WriteOwner,
            IdentityPreparation::ReadOwner,
            IdentityPreparation::WriteRoot,
            IdentityPreparation::ReadRoot,
            IdentityPreparation::SeedRoot,
            IdentityPreparation::ReadSeed,
            IdentityPreparation::Freeze("TASK_COOKIE"),
            IdentityPreparation::Freeze("TASK_COOKIE_B"),
            IdentityPreparation::Freeze("THREAD_OWNER"),
            IdentityPreparation::Freeze("ROOT_AFFILIATION"),
            IdentityPreparation::Freeze("COOKIE_CTL"),
            IdentityPreparation::Freeze("OWNER_CTL"),
            IdentityPreparation::Freeze("ROOT_CTL"),
            IdentityPreparation::Freeze("LOADER_GATE_CTL"),
        ]
    );
    for fail in 0..expected.len() {
        let mut calls = Vec::new();
        let mut linked = false;
        let result = prepare_identity_with(true, true, |step| {
            calls.push(step);
            if calls.len() == fail + 1 {
                bail!("injected gate setup failure");
            }
            Ok(())
        })
        .map(|()| {
            linked = true;
        });
        assert!(result.is_err());
        assert!(!linked);
        assert_eq!(calls, expected[..=fail]);
    }
}

#[test]
fn gate_preparation_publishes_loader_control_before_freeze() {
    // Gate-1 preparation publishes limit 256 / format 2 with an exact
    // readback, then freezes LOADER_GATE_CTL against userspace writes
    // while LOADER_GATE_ACK stays writable for the later U1-U3 store.
    // Publication runs before links: every step below precedes program
    // loads in the session order.
    let mut observed = Vec::new();
    prepare_identity_with(true, true, |step| {
        observed.push(step);
        Ok(())
    })
    .unwrap();
    let position = |step| observed.iter().position(|actual| *actual == step).unwrap();
    assert!(
        position(IdentityPreparation::WriteLoaderGate)
            < position(IdentityPreparation::ReadLoaderGate)
    );
    assert!(
        position(IdentityPreparation::ReadLoaderGate)
            < position(IdentityPreparation::Freeze("LOADER_GATE_CTL"))
    );
    assert!(
        !observed.contains(&IdentityPreparation::Freeze("LOADER_GATE_ACK")),
        "the acknowledgement map stays unfrozen"
    );
    for fail in 0..observed.len() {
        let mut calls = Vec::new();
        let mut linked = false;
        let result = prepare_identity_with(true, true, |step| {
            calls.push(step);
            if calls.len() == fail + 1 {
                bail!("injected loader-gate setup failure");
            }
            Ok(())
        })
        .map(|()| {
            linked = true;
        });
        assert!(result.is_err());
        assert!(!linked);
        assert_eq!(calls, observed[..=fail]);
    }
}

#[test]
fn initial_loader_gate_control_publishes_limit_format() {
    // The loader-published image BPF's gate_control() accepts: limit
    // 256, format 2, every counter zero. Every word is pinned: a wrong
    // limit or format fails the gate closed and cutover never latches.
    let control = super::initial_loader_gate_control();
    assert_eq!(control.limit, 256);
    assert_eq!(control.cutover, 0);
    assert_eq!(control.admitted, 0);
    assert_eq!(control.refusals, 0);
    assert_eq!(control.retired, 0);
    assert_eq!(control.reclaims, 0);
    assert_eq!(control.retained, 0);
    assert_eq!(control.retained_peak, 0);
    assert_eq!(control.update_losses, 0);
    assert_eq!(control.corrupt, 0);
    assert_eq!(control.undecided, 0);
    assert_eq!(control.format, 2);
}

#[test]
fn loader_gate_control_readback_rejects_each_field_mismatch() {
    let expected = super::initial_loader_gate_control();
    super::validate_loader_gate_control_readback(expected, expected).unwrap();
    // Twelve u64 words; each one alone must fail the exact readback.
    for word in 0..12 {
        let mut actual = expected;
        let cell = match word {
            0 => &mut actual.limit,
            1 => &mut actual.cutover,
            2 => &mut actual.admitted,
            3 => &mut actual.refusals,
            4 => &mut actual.retired,
            5 => &mut actual.reclaims,
            6 => &mut actual.retained,
            7 => &mut actual.retained_peak,
            8 => &mut actual.update_losses,
            9 => &mut actual.corrupt,
            10 => &mut actual.undecided,
            _ => &mut actual.format,
        };
        *cell = cell.wrapping_add(1);
        assert!(
            super::validate_loader_gate_control_readback(expected, actual).is_err(),
            "word {word} must fail the readback"
        );
    }
}

#[test]
fn gate0_preparation_has_no_bank_steps() {
    // Gate-0 preparation keeps exactly the historical step sequence.
    let mut owned = Vec::new();
    prepare_identity_with(true, false, |step| {
        owned.push(step);
        Ok(())
    })
    .unwrap();
    assert!(!owned.contains(&IdentityPreparation::WriteBankSelect));
    assert!(!owned.contains(&IdentityPreparation::ReadBankSelect));
    assert!(
        !owned.contains(&IdentityPreparation::Freeze("TASK_COOKIE_B")),
        "gate-0 freezes no bank storage"
    );
    let mut unowned = Vec::new();
    prepare_identity_with(false, false, |step| {
        unowned.push(step);
        Ok(())
    })
    .unwrap();
    assert!(!unowned.contains(&IdentityPreparation::WriteBankSelect));
    assert!(!unowned.contains(&IdentityPreparation::ReadBankSelect));
}

#[test]
fn gate0_preparation_has_no_loader_gate_steps() {
    // Gate-0 preparation publishes and freezes no gate control: the
    // object carries no gate maps, so publication would refuse.
    for owned in [false, true] {
        let mut observed = Vec::new();
        prepare_identity_with(owned, false, |step| {
            observed.push(step);
            Ok(())
        })
        .unwrap();
        assert!(!observed.contains(&IdentityPreparation::WriteLoaderGate));
        assert!(!observed.contains(&IdentityPreparation::ReadLoaderGate));
        assert!(
            !observed.contains(&IdentityPreparation::Freeze("LOADER_GATE_CTL")),
            "gate-0 freezes no gate control"
        );
    }
}

#[test]
fn identity_controls_read_back_every_named_field() {
    assert_eq!(
        cookie_control_fields(ImageIdentityControl {
            limit: 1,
            next_ticket: 2,
            unavailable: 3,
            create_failures: 4,
            retry_exhausted: 5
        }),
        [1, 2, 3, 4, 5]
    );
    assert_eq!(
        owner_control_fields(ThreadOwnerControl {
            limit: 1,
            outstanding: 2,
            poison: 3,
            admission_failures: 4,
            reclamation_failures: 5,
            abandoned_start: 6,
            abandoned_discovery: 7
        }),
        [1, 2, 3, 4, 5, 6, 7]
    );
    assert_eq!(
        root_control_fields(RootAffiliationControl {
            affiliation_reserved: 1,
            failure_flags: 2,
            admission_failures: 3,
            create_failures: 4,
            malformed_failures: 5,
            classifier_failures: 6,
            delete_failures: 7,
            refund_failures: 8,
        }),
        [1, 2, 3, 4, 5, 6, 7, 8]
    );
}

#[test]
fn root_control_validator_rejects_each_individual_field_mismatch() {
    let expected = initial_root_control(true);
    validate_root_control_readback(expected, expected).unwrap();
    for actual in [
        RootAffiliationControl {
            affiliation_reserved: 0,
            ..expected
        },
        RootAffiliationControl {
            failure_flags: 1,
            ..expected
        },
        RootAffiliationControl {
            admission_failures: 1,
            ..expected
        },
        RootAffiliationControl {
            create_failures: 1,
            ..expected
        },
        RootAffiliationControl {
            malformed_failures: 1,
            ..expected
        },
        RootAffiliationControl {
            classifier_failures: 1,
            ..expected
        },
        RootAffiliationControl {
            delete_failures: 1,
            ..expected
        },
        RootAffiliationControl {
            refund_failures: 1,
            ..expected
        },
    ] {
        assert!(validate_root_control_readback(expected, actual).is_err());
    }
}

#[test]
fn root_seed_uses_exact_original_pidfd_abi_and_same_fd_readback() {
    use std::os::fd::{AsFd as _, AsRawFd as _};

    const TEST: &str =
        "attach::tests::root_seed_uses_exact_original_pidfd_abi_and_same_fd_readback";
    if !crate::test_support::isolation::enter(TEST, "root-seed-fd0") {
        return;
    }

    let map = tempfile::tempfile().unwrap();
    let stdin = std::io::stdin();
    assert_eq!(stdin.as_fd().as_raw_fd(), 0);
    let map_fd = map.as_fd();
    let pidfd = stdin.as_fd();
    let expected_map_fd = map_fd.as_raw_fd() as u32;
    let mut calls = Vec::new();
    root_affiliation_element_with(
        map_fd,
        pidfd,
        RootElementOperation::Seed,
        |command, attr, size| {
            assert_eq!(size, std::mem::size_of::<BpfMapElementAttr>());
            assert_eq!(attr.map_fd, expected_map_fd);
            // SAFETY: the production seam keeps exact typed storage live for the call.
            calls.push((
                command,
                unsafe { *(attr.key as *const i32) },
                unsafe { *(attr.value as *const u64) },
                attr.flags,
            ));
            Ok(())
        },
    )
    .unwrap();
    root_affiliation_element_with(
        map_fd,
        pidfd,
        RootElementOperation::Read,
        |command, attr, size| {
            assert_eq!(size, std::mem::size_of::<BpfMapElementAttr>());
            assert_eq!(attr.map_fd, expected_map_fd);
            // SAFETY: simulate the kernel's exact positive u64 readback.
            unsafe { *(attr.value as *mut u64) = 1 };
            calls.push((
                command,
                unsafe { *(attr.key as *const i32) },
                unsafe { *(attr.value as *const u64) },
                attr.flags,
            ));
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(calls, [(2, 0, 1, BPF_NOEXIST), (1, 0, 1, 0)]);
}

#[test]
fn root_seed_refuses_duplicate_absence_errors_and_nonpositive_readback() {
    use std::os::fd::AsFd as _;
    let map = tempfile::tempfile().unwrap();
    let process = tempfile::tempfile().unwrap();
    let map_fd = map.as_fd();
    let pidfd = process.as_fd();
    for (operation, errno) in [
        (RootElementOperation::Seed, libc::EEXIST),
        (RootElementOperation::Read, libc::ENOENT),
        (RootElementOperation::Read, libc::EPERM),
    ] {
        let error = root_affiliation_element_with(map_fd, pidfd, operation, |_, _, _| {
            Err(std::io::Error::from_raw_os_error(errno))
        })
        .unwrap_err();
        assert_eq!(
            error
                .root_cause()
                .downcast_ref::<std::io::Error>()
                .and_then(std::io::Error::raw_os_error),
            Some(errno)
        );
    }
    root_affiliation_element_with(map_fd, pidfd, RootElementOperation::Read, |_, attr, _| {
        // SAFETY: the production read seam supplies a live writable u64.
        unsafe { *(attr.value as *mut u64) = ROOT_AFFILIATION_POSITIVE };
        Ok(())
    })
    .unwrap();
    for invalid in [0, 2, u64::MAX] {
        let error = root_affiliation_element_with(
            map_fd,
            pidfd,
            RootElementOperation::Read,
            |_, attr, _| {
                // SAFETY: the production read seam supplies a live writable u64.
                unsafe { *(attr.value as *mut u64) = invalid };
                Ok(())
            },
        )
        .unwrap_err();
        assert!(format!("{error:#}").contains("expected positive value 1"));
    }
}

#[test]
fn root_seed_authority_requires_exact_pid_scope_and_original_descriptor() {
    use std::os::fd::{AsFd as _, AsRawFd as _};
    let missing = root_seed_authority(
        &Scope::Pid(17),
        17,
        Err(std::io::Error::other("process pin has no original pidfd")),
    )
    .unwrap_err();
    assert!(format!("{missing:#}").contains("no original pidfd"));
    let process = tempfile::tempfile().unwrap();
    let pidfd = process.as_fd();
    assert_eq!(
        root_seed_authority(&Scope::Pid(17), 17, Ok(pidfd))
            .unwrap()
            .as_raw_fd(),
        process.as_raw_fd()
    );
    assert!(root_seed_authority(&Scope::Pid(18), 17, Ok(pidfd)).is_err());
    let directory = tempfile::tempdir().unwrap();
    let dir = std::sync::Arc::new(std::fs::File::open(directory.path()).unwrap());
    assert!(
        root_seed_authority(
            &Scope::Cgroup {
                id: 1,
                path: directory.path().to_path_buf(),
                dir
            },
            17,
            Ok(pidfd)
        )
        .is_err()
    );
}

#[test]
fn root_seed_authority_accepts_a_cgroup_naming_the_child() {
    use std::os::fd::{AsFd as _, AsRawFd as _};
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("cgroup.procs"), "4242\n").unwrap();
    let scope = crate::scope::cgroup(dir.path()).unwrap();
    let process = tempfile::tempfile().unwrap();
    let pidfd = process.as_fd();
    assert_eq!(
        super::root_seed_authority(&scope, 4242, Ok(pidfd))
            .expect("a cgroup naming the child seeds")
            .as_raw_fd(),
        process.as_raw_fd()
    );
}

#[test]
fn root_seed_authority_refuses_a_cgroup_missing_the_child() {
    use std::os::fd::AsFd as _;
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("cgroup.procs"), "99999999\n").unwrap();
    let scope = crate::scope::cgroup(dir.path()).unwrap();
    let process = tempfile::tempfile().unwrap();
    let error = super::root_seed_authority(&scope, 4242, Ok(process.as_fd()))
        .expect_err("a cgroup missing the child seeds nothing");
    assert!(format!("{error:#}").contains("not a member"), "{error:#}");
}

#[test]
fn pid_lifecycle_tap_keeps_unowned_process_wide_arms_empty() {
    use super::{UProbeScope, pid_lifecycle_tap_for};
    use std::num::NonZeroU32;
    let domain = crate::events::DiscoveryDomain::test_standin(801);
    assert!(
        pid_lifecycle_tap_for(UProbeScope::AllProcesses, None, &domain).is_none(),
        "unowned all-processes carries no tap"
    );
    assert!(
        pid_lifecycle_tap_for(UProbeScope::CallingProcess, NonZeroU32::new(7), &domain).is_none(),
        "the calling-process arm stays empty even with an owned pid"
    );
}

#[test]
fn pid_lifecycle_tap_keeps_the_one_process_arm() {
    use super::{UProbeScope, pid_lifecycle_tap_for};
    use std::num::NonZeroU32;
    let domain = crate::events::DiscoveryDomain::test_standin(802);
    let tap = pid_lifecycle_tap_for(
        UProbeScope::OneProcess(NonZeroU32::new(7).unwrap()),
        None,
        &domain,
    )
    .expect("one-process keeps its tap");
    assert_eq!(tap.test_pid(), 7);
}

#[test]
fn pid_lifecycle_tap_covers_the_owned_child_beside_all_processes() {
    use super::{UProbeScope, pid_lifecycle_tap_for};
    use std::num::NonZeroU32;
    let domain = crate::events::DiscoveryDomain::test_standin(803);
    let tap = pid_lifecycle_tap_for(UProbeScope::AllProcesses, NonZeroU32::new(9), &domain)
        .expect("all-processes with an owned child taps the child");
    assert_eq!(tap.test_pid(), 9);
}

#[test]
fn root_control_is_zero_unowned_and_charged_once_owned() {
    assert_eq!(root_control_fields(initial_root_control(false)), [0; 8]);
    assert_eq!(
        root_control_fields(initial_root_control(true)),
        [1, 0, 0, 0, 0, 0, 0, 0]
    );
}

#[test]
fn required_hooks_rollback_all_prior_links_and_retain_source() {
    let hooks = ["sched_process_exec", "sched_process_exit", "task_newtask"];
    for fail in 0..3 {
        let mut operations = Vec::new();
        let error = attach_lifecycle_with(
            &mut operations,
            |operations, name| {
                operations.push(format!("attach {name}"));
                if name == hooks[fail] {
                    return Err(std::io::Error::from_raw_os_error(libc::EPERM).into());
                }
                Ok(name)
            },
            |operations, name, _| {
                operations.push(format!("detach {name}"));
                bail!("rollback {name} failed")
            },
        )
        .unwrap_err();
        assert!(error.downcast_ref::<std::io::Error>().is_some());
        let mut expected: Vec<_> = hooks[..=fail]
            .iter()
            .map(|name| format!("attach {name}"))
            .collect();
        expected.extend(
            hooks[..fail]
                .iter()
                .rev()
                .map(|name| format!("detach {name}")),
        );
        assert_eq!(operations, expected);
        let rendered = format!("{error:#}");
        assert!(rendered.contains(hooks[fail]));
        for name in &hooks[..fail] {
            assert!(rendered.contains(&format!("rollback {name} failed")));
        }
    }
    let mut calls = Vec::new();
    let links = attach_lifecycle_with(
        &mut calls,
        |calls, name| {
            calls.push(name);
            Ok(name)
        },
        |_, _, _| Ok(()),
    )
    .unwrap();
    assert_eq!(links, hooks);
    assert_eq!(calls, hooks);
}

#[test]
fn cleanup_hooks_detach_after_shuffled_static_dynamic_and_diagnostic_links() {
    let mut detached = Vec::new();
    let failures = detach_selected_with(
        vec![
            (ProducerProgram::RawTracePoint("sched_process_exit"), "exit"),
            (
                ProducerProgram::UProbe("function_list_return"),
                "dynamic return",
            ),
            (ProducerProgram::UProbe("p11_entry"), "diagnostic"),
            (ProducerProgram::RawTracePoint("sched_process_exec"), "exec"),
            (ProducerProgram::UProbe("p11_return"), "static return"),
            (ProducerProgram::BtfTracePoint("task_newtask"), "typed"),
            (
                ProducerProgram::UProbe("function_list_entry"),
                "dynamic entry",
            ),
            (ProducerProgram::UProbe("p11_entry"), "static entry"),
        ],
        |link| {
            detached.push(link);
            bail!("detach {link}")
        },
    );
    assert_eq!(failures.len(), 8);
    assert_eq!(&detached[6..], &["exit", "exec"]);
}

fn terminal_fixture_payload(
    file: &std::fs::File,
    producer: ProducerProgram,
) -> (OwnedLink, ProducerProgram) {
    (
        OwnedLink::Multi(vec![file.try_clone().unwrap().into()]),
        producer,
    )
}

#[test]
fn owner_terminal_hooks_registered_control_joins_actual_original_ownership() {
    let file = Arc::new(tempfile::tempfile().unwrap());
    let original = Arc::downgrade(&file);
    let worker = CleanupWorker::pre_start_with(
        Box::new(move |payload, _| {
            assert!(original.upgrade().unwrap().metadata().is_ok());
            drop(payload.take());
            Ok(())
        }),
        Arc::new(|| std::time::Duration::ZERO),
    );
    let mut source = Some(terminal_fixture_payload(
        &file,
        ProducerProgram::UProbe("p11_entry"),
    ));
    let mut calls = Vec::new();
    let mut failures = submit_terminal_ownership(&worker, Arc::new(vec![file]), |family| {
        calls.push(family);
        match family {
            TerminalProducerFamily::Registered => source.take().into_iter().map(Ok).collect(),
            TerminalProducerFamily::InstanceHooks => Vec::new(),
        }
    });
    let mut job = OwnedProducerDetach::Pending {
        worker,
        started: std::time::Instant::now(),
        had_work: true,
        progress: cleanup_worker::DetachPollPrinter::new(),
    };
    let mut detached = false;
    let mut out = Vec::new();
    job.drive(&mut failures, &mut detached, &mut 0, || false, &mut out)
        .unwrap();
    assert!(source.is_none() && detached);
    assert_eq!(
        calls
            .iter()
            .filter(|family| **family == TerminalProducerFamily::Registered)
            .count(),
        1
    );
    assert!(
        String::from_utf8(out)
            .unwrap()
            .contains("1/1 links released")
    );
}

#[test]
fn owner_terminal_hooks_all_original_owners_enter_the_same_receipt() {
    let file = Arc::new(tempfile::tempfile().unwrap());
    let original = Arc::downgrade(&file);
    let (entered, entered_rx) = std::sync::mpsc::channel();
    let (release, released) = std::sync::mpsc::channel();
    let released = std::sync::Mutex::new(released);
    let closed = Arc::new(std::sync::Mutex::new(Vec::new()));
    let close_log = Arc::clone(&closed);
    let worker = CleanupWorker::pre_start_with(
        Box::new(move |payload, program| {
            if matches!(program, ProducerProgram::InstanceHook(_)) {
                let prior = close_log.lock().unwrap();
                assert!(prior.contains(&ProducerProgram::UProbe("p11_return")));
                assert!(
                    prior.contains(&ProducerProgram::RawTracePoint("sched_process_exit")),
                    "instance hooks retire after registered endpoint/lifecycle producers"
                );
                drop(prior);
                entered.send(()).unwrap();
                let _ = released
                    .lock()
                    .unwrap()
                    .recv_timeout(std::time::Duration::from_secs(5));
            }
            assert!(original.upgrade().unwrap().metadata().is_ok());
            drop(payload.take());
            close_log.lock().unwrap().push(program);
            Ok(())
        }),
        Arc::new(|| std::time::Duration::ZERO),
    );
    let mut registered = vec![
        terminal_fixture_payload(&file, ProducerProgram::UProbe("p11_entry")),
        terminal_fixture_payload(&file, ProducerProgram::UProbe("p11_return")),
        terminal_fixture_payload(&file, ProducerProgram::RawTracePoint("sched_process_exit")),
    ];
    let mut hooks: Vec<_> = INSTANCE_PROGRAMS
        .iter()
        .map(|(program, _)| terminal_fixture_payload(&file, ProducerProgram::InstanceHook(program)))
        .collect();
    let mut failures = submit_terminal_ownership(&worker, Arc::new(vec![file]), |family| {
        std::mem::take(match family {
            TerminalProducerFamily::Registered => &mut registered,
            TerminalProducerFamily::InstanceHooks => &mut hooks,
        })
        .into_iter()
        .map(Ok)
        .collect()
    });
    let hook_started = entered_rx
        .recv_timeout(std::time::Duration::from_millis(200))
        .is_ok();
    let before = worker.progress();
    // Always release and actually join this owned worker before asserting,
    // including the current registered-only RED implementation.
    for _ in INSTANCE_PROGRAMS {
        let _ = release.send(());
    }
    let mut job = OwnedProducerDetach::Pending {
        worker,
        started: std::time::Instant::now(),
        had_work: true,
        progress: cleanup_worker::DetachPollPrinter::new(),
    };
    let mut detached = false;
    let mut out = Vec::new();
    let result = job.drive(&mut failures, &mut detached, &mut 0, || false, &mut out);
    assert!(
        hooks.is_empty(),
        "a completed worker cannot omit the four original instance-hook owners"
    );
    assert!(
        hook_started && before.released < before.total,
        "an actual hook close must remain unsettled until its leaf returns"
    );
    result.unwrap();
    assert!(detached);
    assert!(
        String::from_utf8(out)
            .unwrap()
            .contains("7/7 links released")
    );
}

#[test]
fn owner_terminal_hooks_partial_take_failure_cannot_claim_complete() {
    let file = Arc::new(tempfile::tempfile().unwrap());
    let worker = CleanupWorker::pre_start_with(
        Box::new(|payload, _| {
            drop(payload.take());
            Ok(())
        }),
        Arc::new(|| std::time::Duration::ZERO),
    );
    let mut registered = vec![terminal_fixture_payload(
        &file,
        ProducerProgram::UProbe("p11_entry"),
    )];
    let mut hooks: Vec<_> = INSTANCE_PROGRAMS
        .iter()
        .map(|(program, _)| terminal_fixture_payload(&file, ProducerProgram::InstanceHook(program)))
        .collect();
    let mut refused_original = None;
    let mut failures = submit_terminal_ownership(&worker, Arc::new(vec![file]), |family| {
        if family == TerminalProducerFamily::Registered {
            return std::mem::take(&mut registered)
                .into_iter()
                .map(Ok)
                .collect();
        }
        let mut outcomes: Vec<_> = std::mem::take(&mut hooks).into_iter().map(Ok).collect();
        let refused =
            std::mem::replace(&mut outcomes[1], Err(anyhow!("original hook take refused")));
        // Exactly as a failed Aya take: original owner remains in its
        // registry envelope; the worker never acquires that handle.
        refused_original = refused.ok();
        outcomes
    });
    let mut job = OwnedProducerDetach::Pending {
        worker,
        started: std::time::Instant::now(),
        had_work: true,
        progress: cleanup_worker::DetachPollPrinter::new(),
    };
    let mut detached = false;
    let mut out = Vec::new();
    let result = job.drive(&mut failures, &mut detached, &mut 0, || false, &mut out);
    assert!(
        result.is_err(),
        "one failed original hook take must refuse completed cleanup"
    );
    assert!(!detached && refused_original.is_some());
    let text = String::from_utf8(out).unwrap();
    assert!(
        text.contains("cleanup incomplete") && text.contains("1 uncertain"),
        "{text}"
    );
}

#[test]
fn owner_terminal_prior_live_work_requires_the_original_joined_receipt() {
    let file = std::sync::Arc::new(tempfile::tempfile().unwrap());
    let original = std::sync::Arc::downgrade(&file);
    let worker = CleanupWorker::pre_start_with(
        Box::new(move |payload, _| {
            assert!(original.upgrade().unwrap().metadata().is_ok());
            drop(payload.take());
            Ok(())
        }),
        Arc::new(|| std::time::Duration::ZERO),
    );
    let ticket = worker
        .submit_live(
            vec![(
                OwnedLink::Multi(vec![file.try_clone().unwrap().into()]),
                ProducerProgram::UProbe("p11_entry"),
            )],
            Arc::new(vec![file]),
            DetachOrder,
        )
        .unwrap();
    assert!(worker.has_submissions());
    worker.begin_terminal();
    // The terminal batch can be empty while earlier actual live work
    // still belongs to this exact coordinator and receipt.
    worker.submit(Vec::new(), Arc::default(), DetachOrder);
    let mut job = OwnedProducerDetach::Pending {
        worker,
        started: std::time::Instant::now(),
        had_work: true,
        progress: cleanup_worker::DetachPollPrinter::new(),
    };
    let mut detached = false;
    let mut failures = Vec::new();
    let mut wall = 0;
    let mut out = Vec::new();
    job.drive(&mut failures, &mut detached, &mut wall, || false, &mut out)
        .unwrap();
    assert!(detached && matches!(job, OwnedProducerDetach::Complete));
    assert!(
        String::from_utf8(out.clone())
            .unwrap()
            .contains("1/1 links released")
    );
    job.drive(&mut failures, &mut detached, &mut wall, || true, &mut out)
        .unwrap();
    assert_eq!(
        String::from_utf8(out)
            .unwrap()
            .matches("cleanup completed")
            .count(),
        1
    );
    drop(ticket);
}

#[test]
fn selected_cleanup_poll_keeps_blocked_original_worker_until_joined_receipt() {
    let (release, released) = std::sync::mpsc::channel();
    let released = std::sync::Mutex::new(released);
    let (entered, entered_rx) = std::sync::mpsc::channel();
    let worker = CleanupWorker::pre_start_with(
        Box::new(move |payload, _| {
            entered.send(()).unwrap();
            released
                .lock()
                .unwrap()
                .recv_timeout(std::time::Duration::from_secs(5))
                .unwrap();
            drop(payload.take());
            Ok(())
        }),
        Arc::new(|| std::time::Duration::ZERO),
    );
    worker.submit(
        vec![(
            OwnedLink::Multi(Vec::new()),
            ProducerProgram::UProbe("p11_entry"),
        )],
        Arc::default(),
        DetachOrder,
    );
    entered_rx
        .recv_timeout(std::time::Duration::from_secs(5))
        .unwrap();
    let mut job = OwnedProducerDetach::Pending {
        worker,
        started: std::time::Instant::now(),
        had_work: true,
        progress: cleanup_worker::DetachPollPrinter::new(),
    };
    for _ in 0..4 {
        assert!(
            !job.ready_to_finish(),
            "started close cannot grant settlement"
        );
        assert!(matches!(job, OwnedProducerDetach::Pending { .. }));
    }
    release.send(()).unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while !job.ready_to_finish() {
        assert!(std::time::Instant::now() < deadline);
        std::thread::yield_now();
    }
    assert!(
        matches!(job, OwnedProducerDetach::Pending { .. }),
        "readiness must not consume job"
    );
    let mut detached = false;
    job.drive(
        &mut Vec::new(),
        &mut detached,
        &mut 0,
        || false,
        &mut std::io::sink(),
    )
    .unwrap();
    assert!(detached && matches!(job, OwnedProducerDetach::Complete));
}

#[test]
fn owned_detach_poll_preserves_original_worker_and_leases() {
    // A poll before begin is refused without consuming: the Session
    // can still begin its owned detach afterwards.
    let mut idle = OwnedProducerDetach::NotStarted;
    let mut failures = Vec::new();
    let mut detached = false;
    let mut wall = 0;
    let error = idle
        .poll_with_progress(
            &mut failures,
            &mut detached,
            &mut wall,
            &mut std::io::sink(),
            true,
        )
        .expect_err("a poll before begin is refused");
    assert_eq!(format!("{error:#}"), "owned producer detach not begun");
    assert!(
        matches!(idle, OwnedProducerDetach::NotStarted),
        "a refused poll keeps NotStarted for the later begin"
    );
    assert!(!detached && failures.is_empty());

    // A real worker with a blocked closer and a real lease file.
    let file = Arc::new(tempfile::tempfile().unwrap());
    let lease = Arc::downgrade(&file);
    let mut source = Some(terminal_fixture_payload(
        &file,
        ProducerProgram::UProbe("p11_entry"),
    ));
    let (release, released) = std::sync::mpsc::channel();
    let released = std::sync::Mutex::new(released);
    let (entered, entered_rx) = std::sync::mpsc::channel();
    let worker = CleanupWorker::pre_start_with(
        Box::new(move |payload, _| {
            entered.send(()).unwrap();
            released
                .lock()
                .unwrap()
                .recv_timeout(std::time::Duration::from_secs(5))
                .unwrap();
            drop(payload.take());
            Ok(())
        }),
        Arc::new(|| std::time::Duration::ZERO),
    );
    worker.submit(
        source.take().into_iter().collect(),
        Arc::new(vec![file]),
        DetachOrder,
    );
    entered_rx
        .recv_timeout(std::time::Duration::from_secs(5))
        .unwrap();
    let mut job = OwnedProducerDetach::Pending {
        worker,
        started: std::time::Instant::now(),
        had_work: true,
        progress: cleanup_worker::DetachPollPrinter::new(),
    };
    let original = match &job {
        OwnedProducerDetach::Pending { worker, .. } => worker.original_thread_id(),
        _ => None,
    };
    assert!(original.is_some(), "the owned worker thread is prestarted");
    assert!(source.is_none());
    for _ in 0..3 {
        let progress = job
            .poll_with_progress(
                &mut failures,
                &mut detached,
                &mut wall,
                &mut std::io::sink(),
                true,
            )
            .unwrap();
        assert!(
            matches!(progress, ProducerDetachProgress::Pending),
            "a blocked close keeps the owned detach pending"
        );
        match &job {
            OwnedProducerDetach::Pending { worker, .. } => assert_eq!(
                worker.original_thread_id(),
                original,
                "a pending poll keeps the SAME worker thread"
            ),
            _ => panic!("a pending poll must not consume the owned job"),
        }
        assert!(!detached && failures.is_empty());
        assert!(
            lease.upgrade().is_some_and(|file| file.metadata().is_ok()),
            "a pending poll keeps the original leases"
        );
    }
    release.send(()).unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        let progress = job
            .poll_with_progress(
                &mut failures,
                &mut detached,
                &mut wall,
                &mut std::io::sink(),
                true,
            )
            .unwrap();
        if matches!(progress, ProducerDetachProgress::Complete) {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the released close must settle"
        );
        std::thread::yield_now();
    }
    assert!(detached && failures.is_empty());
    assert!(matches!(job, OwnedProducerDetach::Complete));
    // Completion is idempotent: a settled poll stays settled.
    let progress = job
        .poll_with_progress(
            &mut failures,
            &mut detached,
            &mut wall,
            &mut std::io::sink(),
            true,
        )
        .unwrap();
    assert!(matches!(progress, ProducerDetachProgress::Complete));
    assert!(detached && matches!(job, OwnedProducerDetach::Complete));

    // An unproved job stays unproved and refuses idempotently.
    let mut job = OwnedProducerDetach::Unproved;
    let mut detached = false;
    assert!(
        job.poll_with_progress(
            &mut failures,
            &mut detached,
            &mut wall,
            &mut std::io::sink(),
            true,
        )
        .is_err(),
        "an unproved poll stays a refusal"
    );
    assert!(!detached && matches!(job, OwnedProducerDetach::Unproved));
}

/// A gated detach job over `singles` single links with a scripted
/// worker clock: polls stay Pending until one release per link.
fn gated_detach_job(
    singles: usize,
) -> (
    OwnedProducerDetach,
    Arc<std::sync::Mutex<std::time::Duration>>,
    std::sync::mpsc::Sender<()>,
) {
    let (release, released) = std::sync::mpsc::channel();
    let released = std::sync::Mutex::new(released);
    let now = Arc::new(std::sync::Mutex::new(std::time::Duration::ZERO));
    let worker_now = Arc::clone(&now);
    let worker = CleanupWorker::pre_start_with(
        Box::new(move |payload, _| {
            released
                .lock()
                .unwrap()
                .recv()
                .expect("one release per link");
            drop(payload.take());
            Ok(())
        }),
        Arc::new(move || *worker_now.lock().unwrap()),
    );
    worker.submit(
        (0..singles)
            .map(|_| (OwnedLink::TestSingle, ProducerProgram::UProbe("p11_entry")))
            .collect(),
        Arc::default(),
        DetachOrder,
    );
    let job = OwnedProducerDetach::Pending {
        worker,
        started: std::time::Instant::now(),
        had_work: true,
        progress: cleanup_worker::DetachPollPrinter::new(),
    };
    (job, now, release)
}

#[test]
fn owned_detach_poll_writes_stop_estimate_once_and_progress_on_cadence() {
    let (mut job, now, release) = gated_detach_job(40);
    let mut failures = Vec::new();
    let mut detached = false;
    let mut wall_ms = 0;
    let mut out = Vec::new();
    // The first pending poll prints only the one-shot estimate.
    let progress = job
        .poll_with_progress(&mut failures, &mut detached, &mut wall_ms, &mut out, true)
        .unwrap();
    assert!(
        matches!(progress, ProducerDetachProgress::Pending),
        "a gated close stays pending"
    );
    assert_eq!(
        String::from_utf8(out.clone()).expect("progress lines are UTF-8"),
        "p11scope: closing 40 probe links one at a time (no batched uprobe detach on this kernel); about 2 s, progress follows\n",
        "the first pending poll prints only the one-shot estimate"
    );
    // Half a second in: still no progress line.
    *now.lock().unwrap() = std::time::Duration::from_millis(500);
    let progress = job
        .poll_with_progress(&mut failures, &mut detached, &mut wall_ms, &mut out, true)
        .unwrap();
    assert!(
        matches!(progress, ProducerDetachProgress::Pending),
        "a gated close stays pending"
    );
    let text = String::from_utf8(out.clone()).expect("progress lines are UTF-8");
    assert!(
        !text.contains("cleanup "),
        "no progress before the 1 s cadence: {text:?}"
    );
    // Past one second: the progress line follows, the estimate
    // stays one-shot.
    *now.lock().unwrap() = std::time::Duration::from_secs(2);
    let progress = job
        .poll_with_progress(&mut failures, &mut detached, &mut wall_ms, &mut out, true)
        .unwrap();
    assert!(
        matches!(progress, ProducerDetachProgress::Pending),
        "a gated close stays pending"
    );
    let text = String::from_utf8(out.clone()).expect("progress lines are UTF-8");
    assert!(
        text.contains("p11scope: cleanup 0/40 links released, 2 s\n"),
        "progress follows on cadence: {text:?}"
    );
    assert_eq!(
        text.matches("probe links one at a time").count(),
        1,
        "the estimate stays one-shot"
    );
    // Same second: no duplicate progress.
    let progress = job
        .poll_with_progress(&mut failures, &mut detached, &mut wall_ms, &mut out, true)
        .unwrap();
    assert!(
        matches!(progress, ProducerDetachProgress::Pending),
        "a gated close stays pending"
    );
    let text = String::from_utf8(out.clone()).expect("progress lines are UTF-8");
    assert_eq!(
        text.matches("cleanup ").count(),
        1,
        "no duplicate within the cadence"
    );
    // Release every link and drain to completion (bounded).
    for _ in 0..40 {
        release.send(()).unwrap();
    }
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        let progress = job
            .poll_with_progress(&mut failures, &mut detached, &mut wall_ms, &mut out, true)
            .unwrap();
        if matches!(progress, ProducerDetachProgress::Complete) {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the released close must settle"
        );
        std::thread::yield_now();
    }
    assert!(matches!(job, OwnedProducerDetach::Complete));
    let text = String::from_utf8(out.clone()).expect("progress lines are UTF-8");
    assert_eq!(
        text.matches("probe links one at a time").count(),
        1,
        "one estimate per stop"
    );
    assert_eq!(
        text.matches("cleanup ").count(),
        1,
        "the drain prints no further progress at the same clock"
    );
}

#[test]
fn owned_detach_poll_writes_no_estimate_below_two_second_floor() {
    let (mut job, now, release) = gated_detach_job(1);
    let mut failures = Vec::new();
    let mut detached = false;
    let mut wall_ms = 0;
    let mut out = Vec::new();
    // Below the floor and the cadence: silent.
    let progress = job
        .poll_with_progress(&mut failures, &mut detached, &mut wall_ms, &mut out, true)
        .unwrap();
    assert!(
        matches!(progress, ProducerDetachProgress::Pending),
        "a gated close stays pending"
    );
    let text = String::from_utf8(out.clone()).expect("progress lines are UTF-8");
    assert!(text.is_empty(), "a quick stop stays silent: {text:?}");
    // Past one second: progress follows, still no estimate.
    *now.lock().unwrap() = std::time::Duration::from_secs(2);
    let progress = job
        .poll_with_progress(&mut failures, &mut detached, &mut wall_ms, &mut out, true)
        .unwrap();
    assert!(
        matches!(progress, ProducerDetachProgress::Pending),
        "a gated close stays pending"
    );
    let text = String::from_utf8(out.clone()).expect("progress lines are UTF-8");
    assert!(
        text.contains("p11scope: cleanup 0/1 links released, 2 s\n"),
        "progress follows on cadence: {text:?}"
    );
    assert!(
        !text.contains("probe links one at a time"),
        "no estimate below the 2 s floor: {text:?}"
    );
    // Release the link and drain to completion (bounded).
    release.send(()).unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        let progress = job
            .poll_with_progress(&mut failures, &mut detached, &mut wall_ms, &mut out, true)
            .unwrap();
        if matches!(progress, ProducerDetachProgress::Complete) {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the released close must settle"
        );
        std::thread::yield_now();
    }
    assert!(matches!(job, OwnedProducerDetach::Complete));
    let text = String::from_utf8(out.clone()).expect("progress lines are UTF-8");
    assert!(
        !text.contains("probe links one at a time"),
        "no estimate below the 2 s floor: {text:?}"
    );
}

/// CLI text: default stderr keeps the final completed line only, so a
/// pending detach poll without the diagnostics switch stays silent
/// even past the estimate floor and the progress cadence.
#[test]
fn owned_detach_poll_stays_silent_without_progress_switch() {
    let (mut job, now, release) = gated_detach_job(40);
    let mut failures = Vec::new();
    let mut detached = false;
    let mut wall_ms = 0;
    let mut out = Vec::new();
    for now_ms in [0, 500, 2_000] {
        *now.lock().unwrap() = std::time::Duration::from_millis(now_ms);
        let progress = job
            .poll_with_progress(&mut failures, &mut detached, &mut wall_ms, &mut out, false)
            .unwrap();
        assert!(
            matches!(progress, ProducerDetachProgress::Pending),
            "a gated close stays pending at {now_ms} ms"
        );
    }
    let text = String::from_utf8(out.clone()).expect("progress lines are UTF-8");
    assert!(
        text.is_empty(),
        "no estimate or progress without the switch: {text:?}"
    );
    for _ in 0..40 {
        release.send(()).unwrap();
    }
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        let progress = job
            .poll_with_progress(&mut failures, &mut detached, &mut wall_ms, &mut out, false)
            .unwrap();
        if matches!(progress, ProducerDetachProgress::Complete) {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the released close must settle"
        );
        std::thread::yield_now();
    }
    assert!(matches!(job, OwnedProducerDetach::Complete));
    let text = String::from_utf8(out).expect("progress lines are UTF-8");
    assert!(
        text.is_empty(),
        "settling a polled detach prints nothing by default: {text:?}"
    );
}

#[test]
fn owner_terminal_interrupted_job_cannot_turn_empty_into_success() {
    let (release, released) = std::sync::mpsc::channel();
    let released = std::sync::Mutex::new(released);
    let (entered, entered_rx) = std::sync::mpsc::channel();
    let (done, done_rx) = std::sync::mpsc::channel();
    let worker = CleanupWorker::pre_start_with_spawn(
        Box::new(move |payload, _| {
            entered.send(()).unwrap();
            let _ = released
                .lock()
                .unwrap()
                .recv_timeout(std::time::Duration::from_secs(5));
            drop(payload.take());
            Ok(())
        }),
        Arc::new(|| std::time::Duration::ZERO),
        |task| {
            Ok(std::thread::spawn(move || {
                task();
                let _ = done.send(());
            }))
        },
    );
    worker.submit(
        vec![(
            OwnedLink::Multi(vec![tempfile::tempfile().unwrap().into()]),
            ProducerProgram::UProbe("p11_return"),
        )],
        Arc::default(),
        DetachOrder,
    );
    entered_rx
        .recv_timeout(std::time::Duration::from_secs(2))
        .unwrap();
    let progress = worker.progress();
    assert_eq!(
        (progress.attempted, progress.released, progress.remaining),
        (1, 0, 0)
    );
    let mut job = OwnedProducerDetach::Pending {
        worker,
        started: std::time::Instant::now(),
        had_work: true,
        progress: cleanup_worker::DetachPollPrinter::new(),
    };
    let mut detached = false;
    let mut failures = Vec::new();
    let mut wall = 0;
    let result = job.drive(
        &mut failures,
        &mut detached,
        &mut wall,
        || true,
        &mut Vec::new(),
    );
    // Drain every actual test-owned close/coordinator before asserting.
    release.send(()).unwrap();
    done_rx
        .recv_timeout(std::time::Duration::from_secs(2))
        .unwrap();
    assert!(result.unwrap_err().is::<CleanupInterrupted>());
    assert!(!detached && matches!(job, OwnedProducerDetach::Unproved));
    assert!(
        job.drive(
            &mut failures,
            &mut detached,
            &mut wall,
            || false,
            &mut Vec::new()
        )
        .is_err()
    );
    assert!(!detached);
    assert!(
        !job.ready_to_finish(),
        "abandoned cleanup cannot become retry permission"
    );
}

#[test]
fn owner_terminal_partial_transfer_and_close_failure_stay_unproved() {
    for mode in 0..3 {
        let worker = CleanupWorker::pre_start_with(
            Box::new(move |payload, _| {
                drop(payload.take());
                match mode {
                    0 => Ok(()),
                    1 => Err("injected close failure".into()),
                    _ => panic!("injected close panic"),
                }
            }),
            Arc::new(|| std::time::Duration::ZERO),
        );
        let mut failures = Vec::new();
        if mode == 0 {
            worker.note_transfer_failed(1);
            failures.push("original Aya registry transfer refused".into());
        }
        worker.submit(
            vec![(
                OwnedLink::Multi(Vec::new()),
                ProducerProgram::UProbe("p11_entry"),
            )],
            Arc::default(),
            DetachOrder,
        );
        let mut job = OwnedProducerDetach::Pending {
            worker,
            started: std::time::Instant::now(),
            had_work: true,
            progress: cleanup_worker::DetachPollPrinter::new(),
        };
        let mut detached = false;
        let mut wall = 0;
        assert!(
            job.drive(
                &mut failures,
                &mut detached,
                &mut wall,
                || false,
                &mut Vec::new()
            )
            .is_err()
        );
        assert!(!detached && !failures.is_empty());
        assert!(
            job.drive(
                &mut failures,
                &mut detached,
                &mut wall,
                || false,
                &mut Vec::new()
            )
            .is_err()
        );
        assert!(!detached);
    }
}

#[test]
fn failed_then_empty_detach_stays_uncertain_and_refuses_new_links() {
    let failures = vec!["detach failed".into()];
    let mut detached = false;
    assert!(
        finish_producer_detach(&mut detached, &failures, Err(anyhow!("detach failed"))).is_err()
    );
    assert!(!detached);
    assert!(finish_producer_detach(&mut detached, &failures, Ok(())).is_err());
    assert!(!detached);
    assert_eq!(
        events::poll_quantum(detached),
        Some(events::LIVE_POLL_QUANTUM)
    );
    let mut clean = false;
    finish_producer_detach(&mut clean, &[], Ok(())).unwrap();
    assert_eq!(
        events::poll_quantum(clean),
        Some(events::TERMINAL_DRAIN_BOUND)
    );
    assert!(attachment_admission(&failures, true).is_err());
    attachment_admission(&failures, false).unwrap();
}

#[test]
fn quarantine_admits_slots_outside_the_failed_index() {
    // Ruling JK-22a: one detach failure quarantines only its own slot.
    let quarantine: std::collections::BTreeSet<DetachQuarantine> =
        [DetachQuarantine::Slot(7)].into_iter().collect();
    let reasons: std::collections::BTreeMap<DetachQuarantine, String> = [(
        DetachQuarantine::Slot(7),
        "detaching p11_return: link not found".to_string(),
    )]
    .into_iter()
    .collect();
    // The failed index itself stays refused, with its reason.
    let refused =
        attachment_admission_for(&quarantine, &reasons, &ProposedAttachment::Slots(vec![7]))
            .unwrap_err()
            .to_string();
    assert!(refused.contains("slot 7"), "{refused}");
    assert!(refused.contains("detaching p11_return"), "{refused}");
    // Unrelated targets admit.
    attachment_admission_for(
        &quarantine,
        &reasons,
        &ProposedAttachment::Slots(vec![8, 9]),
    )
    .expect("unrelated slots admit");
    attachment_admission_for(&quarantine, &reasons, &ProposedAttachment::None)
        .expect("an empty proposal admits");
}

#[test]
fn quarantine_admits_dynamic_hooks_outside_the_failed_identity() {
    let failed = DetachQuarantine::Dynamic {
        context: 1,
        object: PinnedObjectId(3),
        file_offset: 0x1000,
        cookie: 0x5555,
    };
    let quarantine: std::collections::BTreeSet<DetachQuarantine> =
        [failed.clone()].into_iter().collect();
    let reasons: std::collections::BTreeMap<DetachQuarantine, String> = [(
        failed,
        "detaching dl_debug_state: link not found".to_string(),
    )]
    .into_iter()
    .collect();
    let same = ProposedAttachment::Dynamic {
        context: 1,
        object: PinnedObjectId(3),
        file_offset: 0x1000,
        cookie: 0x5555,
    };
    let refused = attachment_admission_for(&quarantine, &reasons, &same)
        .unwrap_err()
        .to_string();
    assert!(refused.contains("quarantined"), "{refused}");
    assert!(refused.contains("detaching dl_debug_state"), "{refused}");
    // A different cookie is a different hook: it admits, as do slots
    // and diagnostic probes, which share no bookkeeping with it.
    let other_cookie = ProposedAttachment::Dynamic {
        context: 1,
        object: PinnedObjectId(3),
        file_offset: 0x1000,
        cookie: 0x5556,
    };
    attachment_admission_for(&quarantine, &reasons, &other_cookie)
        .expect("an unrelated hook admits");
    attachment_admission_for(&quarantine, &reasons, &ProposedAttachment::Slots(vec![7]))
        .expect("slots admit beside a dynamic quarantine");
    attachment_admission_for(&quarantine, &reasons, &ProposedAttachment::Diagnostic)
        .expect("a diagnostic probe admits beside a dynamic quarantine");
}

#[test]
fn quarantine_maps_a_multi_group_to_its_member_slots() {
    let link = RegisteredLink::MultiUProbe {
        program: "p11_return",
        slots: vec![3, 5],
        fds: Vec::new(),
        registration: None,
    };
    assert_eq!(
        DetachQuarantine::of_link(&link),
        vec![DetachQuarantine::Slot(3), DetachQuarantine::Slot(5)]
    );
}

#[test]
fn global_quarantine_refuses_every_addition() {
    let quarantine: std::collections::BTreeSet<DetachQuarantine> =
        [DetachQuarantine::Global].into_iter().collect();
    let reasons: std::collections::BTreeMap<DetachQuarantine, String> = [(
        DetachQuarantine::Global,
        "closing selected native admission: link not found".to_string(),
    )]
    .into_iter()
    .collect();
    assert!(
        attachment_admission_for(&quarantine, &reasons, &ProposedAttachment::Slots(vec![7]),)
            .is_err()
    );
    assert!(
        attachment_admission_for(
            &quarantine,
            &reasons,
            &ProposedAttachment::Dynamic {
                context: 1,
                object: PinnedObjectId(3),
                file_offset: 0x1000,
                cookie: 0x5555,
            },
        )
        .is_err()
    );
    assert!(
        attachment_admission_for(&quarantine, &reasons, &ProposedAttachment::Diagnostic).is_err()
    );
    attachment_admission_for(&quarantine, &reasons, &ProposedAttachment::None)
        .expect("an empty proposal admits");
}

#[test]
fn empty_quarantine_admits_everything() {
    let quarantine: std::collections::BTreeSet<DetachQuarantine> =
        std::collections::BTreeSet::new();
    let reasons: std::collections::BTreeMap<DetachQuarantine, String> =
        std::collections::BTreeMap::new();
    attachment_admission_for(&quarantine, &reasons, &ProposedAttachment::Slots(vec![7]))
        .expect("slots admit with no failures");
    attachment_admission_for(
        &quarantine,
        &reasons,
        &ProposedAttachment::Dynamic {
            context: 1,
            object: PinnedObjectId(3),
            file_offset: 0x1000,
            cookie: 0x5555,
        },
    )
    .expect("hooks admit with no failures");
    attachment_admission_for(&quarantine, &reasons, &ProposedAttachment::Diagnostic)
        .expect("diagnostics admit with no failures");
}

/// A dummy aya uprobe link id for identity-projection tests. Never
/// attached; only `DetachQuarantine::of_link` (which ignores the id)
/// reads these links, plus one privileged probe that detaches one as
/// an unknown-id lookup (a userspace table miss, no kernel call).
/// SAFETY: `UProbeLinkId` (aya 0.14.0-p2) is a plain id value: nested
/// enums over `RawFd` integers, no `Drop`, no kernel ownership. All-zero
/// bytes select each enum's first variant (`One`/`FdLinkId`) with fd 0,
/// a valid (if meaningless) value that is safe to create, match, and
/// drop. These dummies never reach real attach/detach.
fn dummy_uprobe_link_id() -> UProbeLinkId {
    unsafe { std::mem::MaybeUninit::<UProbeLinkId>::zeroed().assume_init() }
}

/// A dummy aya raw-tracepoint link id, same contract as
/// [`dummy_uprobe_link_id`]: `RawTracePointLinkId` wraps `FdLinkId`
/// (`RawFd`), so all-zero bytes are the valid id 0.
fn dummy_raw_link_id() -> RawTracePointLinkId {
    unsafe { std::mem::MaybeUninit::<RawTracePointLinkId>::zeroed().assume_init() }
}

/// A dummy aya btf-tracepoint link id, same contract as
/// [`dummy_uprobe_link_id`]: `BtfTracePointLinkId` wraps `FdLinkId`
/// (`RawFd`), so all-zero bytes are the valid id 0.
fn dummy_btf_link_id() -> BtfTracePointLinkId {
    unsafe { std::mem::MaybeUninit::<BtfTracePointLinkId>::zeroed().assume_init() }
}

#[test]
fn quarantine_of_link_maps_a_single_uprobe_to_its_slot() {
    let link = RegisteredLink::UProbe {
        program: "p11_return",
        slot: 7,
        id: dummy_uprobe_link_id(),
        registration: None,
    };
    assert_eq!(
        DetachQuarantine::of_link(&link),
        vec![DetachQuarantine::Slot(7)]
    );
}

#[test]
fn revival_detached_from_clears_a_healthy_slot() {
    let retired: std::collections::BTreeSet<usize> = std::collections::BTreeSet::from([0, 1]);
    let cleared = revival_detached_from(
        &[],
        &std::collections::BTreeMap::new(),
        &std::collections::BTreeSet::new(),
        false,
        &retired,
    );
    assert_eq!(cleared, std::collections::BTreeSet::from([0, 1]));
}

#[test]
fn revival_detached_from_skips_a_quarantined_slot() {
    // A Multi detach failure quarantines the slot: revival must not
    // re-clear it every tick (fail closed to a fresh slot).
    let retired: std::collections::BTreeSet<usize> = std::collections::BTreeSet::from([0, 1]);
    let quarantine: std::collections::BTreeSet<DetachQuarantine> =
        std::collections::BTreeSet::from([DetachQuarantine::Slot(0)]);
    let cleared = revival_detached_from(
        &[],
        &std::collections::BTreeMap::new(),
        &quarantine,
        false,
        &retired,
    );
    assert_eq!(cleared, std::collections::BTreeSet::from([1]));
}

#[test]
fn revival_detached_from_global_quarantine_clears_nothing() {
    let retired: std::collections::BTreeSet<usize> = std::collections::BTreeSet::from([0, 1]);
    let quarantine: std::collections::BTreeSet<DetachQuarantine> =
        std::collections::BTreeSet::from([DetachQuarantine::Global]);
    let cleared = revival_detached_from(
        &[],
        &std::collections::BTreeMap::new(),
        &quarantine,
        false,
        &retired,
    );
    assert!(
        cleared.is_empty(),
        "global quarantine clears nothing: {cleared:?}"
    );
}

#[test]
fn revival_detached_from_blocked_clears_nothing() {
    // Singles, a blocking native retirement, or a group deferral:
    // the wrapper folds these into `blocked`.
    let retired: std::collections::BTreeSet<usize> = std::collections::BTreeSet::from([0]);
    let cleared = revival_detached_from(
        &[],
        &std::collections::BTreeMap::new(),
        &std::collections::BTreeSet::new(),
        true,
        &retired,
    );
    assert!(cleared.is_empty());
}

#[test]
fn revival_detached_from_skips_a_covered_slot() {
    // The extraction keeps the existing link-coverage gate.
    let link = RegisteredLink::UProbe {
        program: "p11_return",
        slot: 0,
        id: dummy_uprobe_link_id(),
        registration: None,
    };
    let retired: std::collections::BTreeSet<usize> = std::collections::BTreeSet::from([0, 1]);
    let cleared = revival_detached_from(
        std::slice::from_ref(&link),
        &std::collections::BTreeMap::new(),
        &std::collections::BTreeSet::new(),
        false,
        &retired,
    );
    assert_eq!(cleared, std::collections::BTreeSet::from([1]));
}

#[test]
fn quarantine_of_link_maps_a_dynamic_hook_to_its_identity() {
    let link = RegisteredLink::DynamicUProbe {
        program: "function_list_entry",
        context: LoaderContextId::from_case_id(0),
        object: PinnedObjectId(3),
        file_offset: 0x1000,
        cookie: 0x5555,
        abi: Some(HookAbi::FunctionList),
        id: IndividualLinkId::Perf(dummy_uprobe_link_id()),
    };
    assert_eq!(
        DetachQuarantine::of_link(&link),
        vec![DetachQuarantine::Dynamic {
            context: 1,
            object: PinnedObjectId(3),
            file_offset: 0x1000,
            cookie: 0x5555,
        }]
    );
}

/// Quarantine, snapshot and context matching key on the hook tuple
/// (program/context/object/offset/cookie), never on how the hook is
/// linked: a perf id and a multi link fd at the same tuple share one
/// identity.
#[test]
fn quarantine_of_link_ignores_the_dynamic_link_id_variant() {
    use super::IndividualLinkId;
    let multi_fd = || -> std::os::fd::OwnedFd { std::fs::File::open("/dev/null").unwrap().into() };
    let perf = RegisteredLink::DynamicUProbe {
        program: "dl_debug_state",
        context: LoaderContextId::from_case_id(0),
        object: PinnedObjectId(3),
        file_offset: 0x1000,
        cookie: 0x5555,
        abi: None,
        id: IndividualLinkId::Perf(dummy_uprobe_link_id()),
    };
    let multi = RegisteredLink::DynamicUProbe {
        program: "dl_debug_state",
        context: LoaderContextId::from_case_id(0),
        object: PinnedObjectId(3),
        file_offset: 0x1000,
        cookie: 0x5555,
        abi: None,
        id: IndividualLinkId::Multi(multi_fd()),
    };
    assert_eq!(
        DetachQuarantine::of_link(&perf),
        DetachQuarantine::of_link(&multi)
    );
    assert_eq!(perf.context(), multi.context());
    assert_eq!(perf.producer(), multi.producer());
}

#[test]
fn quarantine_of_link_shares_one_identity_across_loader_and_export_programs() {
    // Entry/return and loader/export programs at the same hook tuple
    // share one quarantine identity: the key omits program/ABI by
    // design (fail-closed; see `DetachQuarantine::Dynamic`).
    let loader = RegisteredLink::DynamicUProbe {
        program: "dl_debug_state",
        context: LoaderContextId::from_case_id(0),
        object: PinnedObjectId(3),
        file_offset: 0x1000,
        cookie: 0x5555,
        abi: None,
        id: IndividualLinkId::Perf(dummy_uprobe_link_id()),
    };
    let export = RegisteredLink::DynamicUProbe {
        program: "function_list_return",
        context: LoaderContextId::from_case_id(0),
        object: PinnedObjectId(3),
        file_offset: 0x1000,
        cookie: 0x5555,
        abi: Some(HookAbi::FunctionList),
        id: IndividualLinkId::Perf(dummy_uprobe_link_id()),
    };
    assert_eq!(
        DetachQuarantine::of_link(&loader),
        DetachQuarantine::of_link(&export)
    );
}

#[test]
fn quarantine_of_link_maps_unattributed_links_globally() {
    let diagnostic = RegisteredLink::DiagnosticUProbe {
        program: "p11_entry",
        id: IndividualLinkId::Perf(dummy_uprobe_link_id()),
    };
    let raw = RegisteredLink::RawTracePoint {
        program: "sched_process_exec",
        id: dummy_raw_link_id(),
    };
    let btf = RegisteredLink::BtfTracePoint {
        program: "task_newtask",
        id: dummy_btf_link_id(),
    };
    for link in [&diagnostic, &raw, &btf] {
        assert_eq!(
            DetachQuarantine::of_link(link),
            vec![DetachQuarantine::Global],
            "unattributed links quarantine globally"
        );
    }
}

#[test]
fn quarantine_partition_splits_mixed_proposals() {
    let quarantine: std::collections::BTreeSet<DetachQuarantine> =
        [DetachQuarantine::Slot(7)].into_iter().collect();
    let reasons: std::collections::BTreeMap<DetachQuarantine, String> = [(
        DetachQuarantine::Slot(7),
        "detaching p11_return: link not found".to_string(),
    )]
    .into_iter()
    .collect();
    // Mixed: the quarantined index splits out, unrelated proceed.
    let (admitted, quarantined) = partition_slots(&quarantine, &reasons, &[7, 8])
        .expect("a mixed proposal partitions instead of refusing");
    assert_eq!(admitted, vec![8]);
    assert_eq!(quarantined, vec![7]);
    // All quarantined: nothing admitted, all listed.
    let (admitted, quarantined) = partition_slots(&quarantine, &reasons, &[7])
        .expect("an all-quarantined proposal partitions");
    assert!(admitted.is_empty());
    assert_eq!(quarantined, vec![7]);
    // Empty and healthy proposals pass through.
    let (admitted, quarantined) =
        partition_slots(&quarantine, &reasons, &[]).expect("an empty proposal partitions");
    assert!(admitted.is_empty() && quarantined.is_empty());
    let (admitted, quarantined) =
        partition_slots(&quarantine, &reasons, &[8, 9]).expect("a healthy proposal partitions");
    assert_eq!(admitted, vec![8, 9]);
    assert!(quarantined.is_empty());
}

#[test]
fn quarantine_partition_keeps_global_whole_batch() {
    let quarantine: std::collections::BTreeSet<DetachQuarantine> =
        [DetachQuarantine::Global].into_iter().collect();
    let reasons: std::collections::BTreeMap<DetachQuarantine, String> = [(
        DetachQuarantine::Global,
        "closing selected native admission: link not found".to_string(),
    )]
    .into_iter()
    .collect();
    // A global quarantine refuses every non-empty batch, as before.
    assert!(
        partition_slots(&quarantine, &reasons, &[7, 8]).is_err(),
        "global stays whole-batch"
    );
    // An empty proposal still admits (idempotent no-op).
    let (admitted, quarantined) = partition_slots(&quarantine, &reasons, &[])
        .expect("an empty proposal admits under global quarantine");
    assert!(admitted.is_empty() && quarantined.is_empty());
}

#[test]
fn quarantine_record_then_partition_refuses_only_the_failed_slot() {
    // Production wiring (no Session/BPF): the failed link's identity
    // records through the shared record path, then the batch partitions.
    let link = RegisteredLink::UProbe {
        program: "p11_return",
        slot: 7,
        id: dummy_uprobe_link_id(),
        registration: None,
    };
    let keys = DetachQuarantine::of_link(&link);
    let mut quarantine = std::collections::BTreeSet::new();
    let mut reasons = std::collections::BTreeMap::new();
    let mut failures = Vec::new();
    record_detach_quarantine(
        &mut quarantine,
        &mut reasons,
        &mut failures,
        keys,
        "detaching p11_return: link not found".to_string(),
    );
    assert_eq!(failures.len(), 1, "the failure message is kept");
    let (admitted, quarantined) = partition_slots(&quarantine, &reasons, &[7, 8])
        .expect("the mixed batch partitions around the failed slot");
    assert_eq!(admitted, vec![8]);
    assert_eq!(quarantined, vec![7]);
    let refused =
        attachment_admission_for(&quarantine, &reasons, &ProposedAttachment::Slots(vec![7]))
            .unwrap_err()
            .to_string();
    assert!(refused.contains("slot 7"), "{refused}");
    assert!(refused.contains("detaching p11_return"), "{refused}");
    attachment_admission_for(&quarantine, &reasons, &ProposedAttachment::Slots(vec![8]))
        .expect("the unrelated slot admits");
}

#[test]
fn quarantine_record_then_admit_refuses_only_the_failed_dynamic_hook() {
    let link = RegisteredLink::DynamicUProbe {
        program: "dl_debug_state",
        context: LoaderContextId::from_case_id(0),
        object: PinnedObjectId(3),
        file_offset: 0x1000,
        cookie: 0x5555,
        abi: None,
        id: IndividualLinkId::Perf(dummy_uprobe_link_id()),
    };
    let keys = DetachQuarantine::of_link(&link);
    let mut quarantine = std::collections::BTreeSet::new();
    let mut reasons = std::collections::BTreeMap::new();
    let mut failures = Vec::new();
    record_detach_quarantine(
        &mut quarantine,
        &mut reasons,
        &mut failures,
        keys,
        "detaching dl_debug_state: link not found".to_string(),
    );
    let same = ProposedAttachment::Dynamic {
        context: 1,
        object: PinnedObjectId(3),
        file_offset: 0x1000,
        cookie: 0x5555,
    };
    let refused = attachment_admission_for(&quarantine, &reasons, &same)
        .unwrap_err()
        .to_string();
    assert!(refused.contains("quarantined"), "{refused}");
    assert!(refused.contains("detaching dl_debug_state"), "{refused}");
    let other_cookie = ProposedAttachment::Dynamic {
        context: 1,
        object: PinnedObjectId(3),
        file_offset: 0x1000,
        cookie: 0x5556,
    };
    attachment_admission_for(&quarantine, &reasons, &other_cookie)
        .expect("an unrelated hook admits");
    attachment_admission_for(&quarantine, &reasons, &ProposedAttachment::Slots(vec![7]))
        .expect("slots admit beside a dynamic quarantine");
}

#[test]
fn quarantine_stop_flags_only_a_global_quarantine() {
    let empty: std::collections::BTreeSet<DetachQuarantine> = std::collections::BTreeSet::new();
    assert!(!is_quarantine_stopped(&empty), "empty never stops");
    let slot: std::collections::BTreeSet<DetachQuarantine> =
        [DetachQuarantine::Slot(7)].into_iter().collect();
    assert!(
        !is_quarantine_stopped(&slot),
        "a per-slot quarantine admits unrelated targets"
    );
    let dynamic: std::collections::BTreeSet<DetachQuarantine> = [DetachQuarantine::Dynamic {
        context: 1,
        object: PinnedObjectId(3),
        file_offset: 0x1000,
        cookie: 0x5555,
    }]
    .into_iter()
    .collect();
    assert!(
        !is_quarantine_stopped(&dynamic),
        "a per-hook quarantine admits unrelated targets"
    );
    let global: std::collections::BTreeSet<DetachQuarantine> =
        [DetachQuarantine::Global].into_iter().collect();
    assert!(
        is_quarantine_stopped(&global),
        "a global quarantine keeps the session-wide refusal"
    );
}

#[test]
fn quarantine_record_keeps_the_first_reason_per_unit() {
    let mut quarantine = std::collections::BTreeSet::new();
    let mut reasons = std::collections::BTreeMap::new();
    let mut failures = Vec::new();
    record_detach_quarantine(
        &mut quarantine,
        &mut reasons,
        &mut failures,
        vec![DetachQuarantine::Slot(7)],
        "first failure".to_string(),
    );
    record_detach_quarantine(
        &mut quarantine,
        &mut reasons,
        &mut failures,
        vec![DetachQuarantine::Slot(7)],
        "second failure".to_string(),
    );
    assert_eq!(failures.len(), 2, "every message is kept");
    assert_eq!(
        reasons.get(&DetachQuarantine::Slot(7)).map(String::as_str),
        Some("first failure"),
        "the first reason wins"
    );
}

#[test]
fn unsupported_environment_hint_preserves_the_underlying_error_chain() {
    #[derive(Debug)]
    struct Injected;
    impl std::fmt::Display for Injected {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("injected loader failure")
        }
    }
    impl std::error::Error for Injected {}

    let error = unsupported_environment_context(
        anyhow::Error::new(Injected).context("loading required typed task_newtask"),
    );
    assert!(error.downcast_ref::<Injected>().is_some());
    let rendered = format!("{error:#}");
    assert!(rendered.contains("loading required typed task_newtask"));
    assert!(rendered.contains("injected loader failure"));
    assert!(rendered.contains(UNSUPPORTED_ENV_HINT));
}

/// A changed-pin refusal keeps its own typed cause and exact text
/// and never gains the privilege hint, wrapped or bare; any other
/// start failure still does (the twin).
#[test]
fn changed_pin_refusal_never_gets_the_unsupported_environment_hint() {
    for (label, error) in [
        ("bare", anyhow::Error::new(PinnedProviderChanged)),
        (
            "wrapped",
            anyhow::Error::new(PinnedProviderChanged).context("attaching the plan"),
        ),
    ] {
        let error = unsupported_environment_context(error);
        assert!(
            error.downcast_ref::<PinnedProviderChanged>().is_some(),
            "{label}: the typed cause survives"
        );
        let rendered = format!("{error:#}");
        assert!(
            !rendered.contains(UNSUPPORTED_ENV_HINT),
            "{label}: {rendered}"
        );
    }
    assert_eq!(
        format!(
            "{}",
            unsupported_environment_context(anyhow::Error::new(PinnedProviderChanged))
        ),
        "a pinned provider object changed before attach; refusing to observe changed bytes"
    );
    let other = unsupported_environment_context(anyhow::anyhow!("map create failed"));
    assert_eq!(format!("{other}"), UNSUPPORTED_ENV_HINT);
    for (label, error) in [
        (
            "bare",
            anyhow::Error::new(PinnedProviderChangedWhileAttaching),
        ),
        (
            "wrapped",
            anyhow::Error::new(PinnedProviderChangedWhileAttaching).context("attaching the plan"),
        ),
    ] {
        let error = unsupported_environment_context(error);
        assert!(
            error
                .downcast_ref::<PinnedProviderChangedWhileAttaching>()
                .is_some(),
            "while-attaching {label}: the typed cause survives"
        );
        let rendered = format!("{error:#}");
        assert!(
            !rendered.contains(UNSUPPORTED_ENV_HINT),
            "while-attaching {label}: {rendered}"
        );
    }
    assert_eq!(
        format!(
            "{}",
            unsupported_environment_context(anyhow::Error::new(
                PinnedProviderChangedWhileAttaching
            ))
        ),
        "a pinned provider object changed while attaching; refusing to observe changed bytes"
    );
}

/// Every changed-pin raise site on the session start path raises the
/// typed cause (two before, two while attaching), never an untyped
/// message: the attach-plan site returns through the environment
/// hint wrapper on the scan-seal and selected starts.
#[test]
fn changed_pin_raise_sites_are_typed() {
    let source = crate::test_support::split_sources::read("src/attach.rs");
    let start = pin_body(source, "    pub(super) fn start_on_backend(", "\n    }\n").unwrap();
    let plan = pin_body(source, "    pub(crate) fn attach_plan(", "\n    }\n").unwrap();
    for (label, body) in [("start_on_backend", start), ("attach_plan", plan)] {
        assert_eq!(
            body.matches("return Err(PinnedProviderChanged.into());")
                .count(),
            1,
            "{label}: the pre-attach check is typed"
        );
        assert_eq!(
            body.matches("return Err(PinnedProviderChangedWhileAttaching.into());")
                .count(),
            1,
            "{label}: the post-attach check is typed"
        );
        assert_eq!(
            body.matches("check_unchanged()").count(),
            2,
            "{label}: exactly the two checks above"
        );
        assert!(
            !body.contains("provider object changed"),
            "{label}: no untyped text"
        );
    }
    assert!(
        plan.find("PinnedProviderChanged.into()") < plan.find("attach_targets("),
        "attach_plan checks before attaching"
    );
    assert!(
        plan.find("attach_targets(") < plan.find("PinnedProviderChangedWhileAttaching"),
        "attach_plan rechecks after attaching"
    );
}

#[test]
fn unsupported_environment_hint_names_the_minimal_live_set() {
    for cap in [
        "CAP_BPF",
        "CAP_CHECKPOINT_RESTORE",
        "CAP_DAC_READ_SEARCH",
        "CAP_PERFMON",
        "CAP_SYS_PTRACE",
    ] {
        assert!(
            UNSUPPORTED_ENV_HINT.contains(cap),
            "the hint must name {cap}: {UNSUPPORTED_ENV_HINT}"
        );
    }
    assert!(
        !UNSUPPORTED_ENV_HINT.contains("CAP_SYS_ADMIN"),
        "the default lane never needs CAP_SYS_ADMIN: {UNSUPPORTED_ENV_HINT}"
    );
    for cause in ["LSM", "seccomp"] {
        assert!(
            UNSUPPORTED_ENV_HINT.contains(cause),
            "the hint must name {cause} enforcement: {UNSUPPORTED_ENV_HINT}"
        );
    }
}

use super::*;

#[test]
fn verifier_budget_refusal_gets_verifier_hint_not_privilege_hint() {
    let error = unsupported_environment_context(
        anyhow::Error::new(aya::programs::ProgramError::LoadError {
            io_error: std::io::Error::from_raw_os_error(libc::E2BIG),
            verifier_log: aya_obj::VerifierLog::new("Processed 1000001 insn".to_string()),
        })
        .context("loading p11_return"),
    );
    let rendered = format!("{error:#}");
    assert!(rendered.contains("loading p11_return"), "{rendered}");
    assert!(rendered.contains("too complex"), "{rendered}");
    assert!(rendered.contains("p11scope doctor"), "{rendered}");
    assert!(!rendered.contains("CAP_BPF"), "{rendered}");
    assert!(!rendered.contains(UNSUPPORTED_ENV_HINT), "{rendered}");
}

#[test]
fn log_exhaustion_refusal_gets_verifier_hint_not_privilege_hint() {
    let error = unsupported_environment_context(
        anyhow::Error::new(aya::programs::ProgramError::LoadError {
            io_error: std::io::Error::from_raw_os_error(libc::ENOSPC),
            verifier_log: aya_obj::VerifierLog::new("truncated verifier dump".to_string()),
        })
        .context("loading p11_return"),
    );
    let rendered = format!("{error:#}");
    assert!(rendered.contains("loading p11_return"), "{rendered}");
    assert!(
        rendered.contains("verifier log filled during a very long check"),
        "{rendered}"
    );
    assert!(!rendered.contains("too complex"), "{rendered}");
    assert!(rendered.contains("p11scope doctor"), "{rendered}");
    assert!(!rendered.contains("CAP_BPF"), "{rendered}");
    assert!(!rendered.contains(UNSUPPORTED_ENV_HINT), "{rendered}");
}

#[test]
fn budget_hint_names_e2big_for_complexity_refusals() {
    let error = unsupported_environment_context(
        anyhow::Error::new(aya::programs::ProgramError::LoadError {
            io_error: std::io::Error::from_raw_os_error(libc::E2BIG),
            verifier_log: aya_obj::VerifierLog::new("Processed 1000001 insn".to_string()),
        })
        .context("loading p11_return"),
    );
    let rendered = format!("{error:#}");
    assert!(rendered.contains("(E2BIG)"), "{rendered}");
    assert!(!rendered.contains("ENOSPC"), "{rendered}");
}

#[test]
fn log_exhaustion_hint_names_enospc_not_e2big() {
    let error = unsupported_environment_context(
        anyhow::Error::new(aya::programs::ProgramError::LoadError {
            io_error: std::io::Error::from_raw_os_error(libc::ENOSPC),
            verifier_log: aya_obj::VerifierLog::new("truncated verifier dump".to_string()),
        })
        .context("loading p11_return"),
    );
    let rendered = format!("{error:#}");
    assert!(
        rendered.contains("verifier log filled during a very long check"),
        "{rendered}"
    );
    assert!(
        rendered.contains("usually the complexity limit"),
        "{rendered}"
    );
    assert!(!rendered.contains("too complex"), "{rendered}");
    assert!(rendered.contains("ENOSPC"), "{rendered}");
    assert!(!rendered.contains("(E2BIG)"), "{rendered}");
    assert!(!rendered.contains(UNSUPPORTED_ENV_HINT), "{rendered}");
}

#[test]
fn permission_refusal_keeps_unsupported_environment_hint() {
    let error = unsupported_environment_context(
        anyhow::Error::new(aya::programs::ProgramError::LoadError {
            io_error: std::io::Error::from_raw_os_error(libc::EPERM),
            verifier_log: aya_obj::VerifierLog::new("denied".to_string()),
        })
        .context("loading p11_return"),
    );
    let rendered = format!("{error:#}");
    assert!(rendered.contains("loading p11_return"), "{rendered}");
    assert!(rendered.contains(UNSUPPORTED_ENV_HINT), "{rendered}");
    assert!(!rendered.contains("too complex"), "{rendered}");
}

#[test]
fn refused_program_load_prints_bounded_summary_not_raw_log() {
    // A refused Detailed program used to dump aya's whole verifier log
    // on stderr (up to about 16 MiB after a log-exhausting refusal).
    // The seam keeps the program name, the errno name and number, and
    // a short tail of the log, naming the truncation with the original
    // byte count — the same bounded shape as the inventory gap reason.
    let log = format!("{}TAIL-MARKER", "f".repeat(300 * 1024 - 11));
    assert_eq!(log.len(), 300 * 1024);
    let error = unsupported_environment_context(
        anyhow::Error::new(aya::programs::ProgramError::LoadError {
            io_error: std::io::Error::from_raw_os_error(libc::E2BIG),
            verifier_log: aya_obj::VerifierLog::new(log),
        })
        .context("loading p11_return"),
    );
    let rendered = format!("{error:#}");
    assert!(
        rendered.len() <= 1024,
        "seam output must stay bounded: {} bytes",
        rendered.len()
    );
    assert!(
        rendered.contains(r#"program "p11_return" refused"#),
        "{rendered}"
    );
    assert!(rendered.contains("E2BIG (os error 7)"), "{rendered}");
    assert!(rendered.contains("TAIL-MARKER"), "{rendered}");
    assert!(rendered.contains("307200 verifier-log bytes"), "{rendered}");
    assert!(
        !rendered.contains(&"f".repeat(1024)),
        "the raw log must not survive the seam"
    );
}

#[test]
fn counter_root_refusal_names_the_program_from_its_loading_context() {
    // Counter-root loads name the program as `loading private counter
    // root {program}` (src/attach/counter_banks.rs:2485,
    // `validate_and_load`); a non-budget refusal there must name the
    // program, not "unknown program". Fails while the extractor misses
    // that shape.
    let error = unsupported_environment_context(
        anyhow::Error::new(aya::programs::ProgramError::LoadError {
            io_error: std::io::Error::from_raw_os_error(libc::EPERM),
            verifier_log: aya_obj::VerifierLog::new("denied".to_string()),
        })
        .context("loading private counter root function_list_return"),
    );
    let rendered = format!("{error:#}");
    assert!(
        rendered.contains(r#"program "function_list_return" refused"#),
        "{rendered}"
    );
    assert!(!rendered.contains("unknown program"), "{rendered}");
}

/// The production wrappers the CLI-level stderr mirror reproduces: `run`
/// adds the start context (`run.rs`), `main` adds the `p11scope: ` prefix
/// (`main.rs`). Both the mirror and the pin below read these constants,
/// so drift in either direction fails a test.
const STDERR_MIRROR_START_CONTEXT: &str = "starting attach session";
const STDERR_MIRROR_MAIN_PREFIX: &str = "p11scope: ";

fn production_wrappers_match(main: &str, run: &str) -> bool {
    main.contains(&format!("\"{STDERR_MIRROR_MAIN_PREFIX}{{e:#}}\""))
        && run.contains(&format!(".context(\"{STDERR_MIRROR_START_CONTEXT}\")"))
}

#[test]
fn stderr_bound_mirror_pins_production_wrappers() {
    // The CLI-level bound test mirrors the `run`/`main` wrappers as
    // literals because the binary entry point is not callable from a
    // unit test; this pin fails if production or the mirror drifts. The
    // mutants prove the pin itself is non-vacuous.
    // Runtime read, not `include_str!` (round-7 depcheck rule:
    // data-includes of Rust-shaped files refuse as ambiguous).
    let main_text = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/main.rs"),
    )
    .expect("read bin main source");
    let run =
        crate::test_support::split_sources::item_body("src/run.rs", "fn attach_session_context");
    assert!(
        production_wrappers_match(&main_text, run),
        "the mirror must track the production wrappers"
    );
    let main_mutant = main_text.replacen("p11scope: {e:#}", "p11scope!", 1);
    assert_ne!(main_mutant, main_text);
    assert!(
        !production_wrappers_match(&main_mutant, run),
        "a changed main wrapper must fail the pin"
    );
    let run_mutant = run.replace("starting attach session", "beginning");
    assert_ne!(run_mutant, run);
    assert!(
        !production_wrappers_match(&main_text, &run_mutant),
        "a changed run context must fail the pin"
    );
}

#[test]
fn refused_program_start_stays_within_the_stderr_bound() {
    // CLI level: the same wrappers `run`/`capture` (run.rs "starting
    // attach session") and `main` ("p11scope: {e:#}") apply, mirrored
    // here because the binary entry point is not callable from a unit
    // test. The mirror reads the pinned constants above, so drift fails
    // `stderr_bound_mirror_pins_production_wrappers`. The exit code
    // stays 1.
    let log = format!("{}TAIL-MARKER", "f".repeat(300 * 1024 - 11));
    let error = unsupported_environment_context(
        anyhow::Error::new(aya::programs::ProgramError::LoadError {
            io_error: std::io::Error::from_raw_os_error(libc::E2BIG),
            verifier_log: aya_obj::VerifierLog::new(log),
        })
        .context("loading p11_return"),
    );
    let error = error.context(STDERR_MIRROR_START_CONTEXT);
    let stderr = format!("{STDERR_MIRROR_MAIN_PREFIX}{error:#}");
    assert!(
        stderr.len() <= 1024,
        "stderr must stay bounded: {} bytes",
        stderr.len()
    );
    assert!(
        stderr.contains(r#"program "p11_return" refused"#),
        "{stderr}"
    );
    assert!(stderr.contains("E2BIG (os error 7)"), "{stderr}");
    assert!(stderr.contains("TAIL-MARKER"), "{stderr}");
    assert!(stderr.contains("307200 verifier-log bytes"), "{stderr}");
    assert_eq!(crate::failure_exit_code(&error), 1);
}

#[test]
fn stderr_bound_leaves_room_for_hint_and_wrappers() {
    // Premise behind the CLI-level stderr bound: every hint plus the
    // fixed `main`/`run` wrappers must leave room for the bounded
    // refusal summary within 1024 bytes. Lengthening a hint past this
    // fails here instead of silently breaking the bound.
    let wrappers = STDERR_MIRROR_MAIN_PREFIX.len()
        + STDERR_MIRROR_START_CONTEXT.len()
        + ": ".len()
        + ": ".len()
        + 1;
    for hint in [
        UNSUPPORTED_ENV_HINT,
        VERIFIER_BUDGET_HINT,
        VERIFIER_BUDGET_HINT_LOG_EXHAUSTION,
    ] {
        assert!(
            hint.len() + STDERR_LOAD_REFUSAL_MAX_BYTES + wrappers <= 1024,
            "hint too long for the stderr bound: {} bytes",
            hint.len()
        );
    }
}

#[test]
fn unsupported_environment_context_keeps_non_load_errors_verbatim() {
    // Only a genuine program-load refusal is summarized; any other
    // failure keeps its chain, with the hint added in front.
    let before = anyhow::anyhow!("some other failure").context("starting workers");
    let expected = format!("{before:#}");
    let after = unsupported_environment_context(before);
    let rendered = format!("{after:#}");
    assert!(rendered.starts_with(UNSUPPORTED_ENV_HINT), "{rendered}");
    assert!(rendered.ends_with(&expected), "{rendered}");
}

fn expected_preparation(unsafe_object: bool) -> Vec<SessionPreparation> {
    use SessionPreparation::*;
    let mut steps = vec![
        ValidatePolicy,
        ValidateRuntime,
        ValidateStopGate,
        ValidatePrograms,
        PublishScope,
        PrepareIdentity,
        PublishDescriptors,
        PublishAsync,
        PublishShapes,
        PublishAttributes,
        PublishObjects,
        FreezePublished,
        SelectScope,
        LoadProgram("dl_debug_state"),
        LoadProgram("function_list_entry"),
        LoadProgram("function_list_return"),
        LoadProgram("interface_entry"),
        LoadProgram("interface_list_entry"),
        LoadProgram("interface_list_return"),
        LoadProgram("interface_list_worker"),
        LoadProgram("interface_return"),
        LoadProgram("p11_entry"),
    ];
    if unsafe_object {
        steps.extend([
            LoadProgram("p11_entry_ia32"),
            LoadProgram("p11_entry_template"),
            LoadProgram("p11_entry_template_pair"),
            LoadProgram("p11_entry_template_second"),
            LoadProgram("p11_entry_template_types"),
        ]);
    }
    steps.extend([
        LoadProgram("p11_return"),
        LoadProgram("sched_process_exec"),
        LoadProgram("sched_process_exit"),
        LoadProgram("task_newtask"),
        LoadImagePrograms,
        FreezeDeferred("CONFIG"),
        FreezeDeferred("DESCRIPTORS"),
        FreezeDeferred("OBJECT_DESCRIPTORS"),
        PublishTailCalls,
        PrepareEventsDomain,
    ]);
    steps
}

#[test]
fn image_program_load_precedes_deferred_freeze_and_lifecycle_activation() {
    for unsafe_object in [false, true] {
        let image_loaded = std::cell::Cell::new(false);
        let deferred_frozen = std::cell::Cell::new(0);
        let activation_called = std::cell::Cell::new(false);
        let preparation =
            prepare_session_with(unsafe_object, StaticRoots::Detailed, false, false, |step| {
                if step == SessionPreparation::LoadImagePrograms {
                    assert_eq!(deferred_frozen.get(), 0);
                    image_loaded.set(true);
                }
                if let SessionPreparation::FreezeDeferred(_) = step {
                    anyhow::ensure!(
                        image_loaded.get(),
                        "native query/hooks must load before deferred policy freeze"
                    );
                    deferred_frozen.set(deferred_frozen.get() + 1);
                }
                Ok(())
            });
        activate_after_preparation_with(preparation, || {
            assert!(image_loaded.get());
            assert_eq!(deferred_frozen.get(), 3);
            activation_called.set(true);
            Ok(())
        })
        .unwrap();
        assert!(activation_called.get());
    }
}

#[test]
fn counter_program_load_precedes_deferred_freeze_and_activation() {
    for roots in [StaticRoots::Detailed, StaticRoots::CounterBanks] {
        for fail_counter in [false, true] {
            let mut seen = Vec::new();
            let mut activated = false;
            let preparation = prepare_session_with(false, roots, false, false, |step| {
                if step == SessionPreparation::LoadCounterPrograms {
                    anyhow::ensure!(
                        !seen.iter().any(|step| matches!(
                            step,
                            SessionPreparation::FreezeDeferred(_)
                                | SessionPreparation::PublishTailCalls
                        )),
                        "counter roots must load before readonly policy freezes"
                    );
                }
                seen.push(step);
                if fail_counter && step == SessionPreparation::LoadCounterPrograms {
                    anyhow::bail!("injected counter root load failure");
                }
                Ok(())
            });
            let result = activate_after_preparation_with(preparation, || {
                activated = true;
                Ok(())
            });
            if roots == StaticRoots::CounterBanks {
                let load = seen
                    .iter()
                    .position(|step| *step == SessionPreparation::LoadCounterPrograms)
                    .unwrap();
                assert_eq!(
                    seen.iter()
                        .filter(|step| { **step == SessionPreparation::LoadCounterPrograms })
                        .count(),
                    1
                );
                if fail_counter {
                    assert!(result.is_err());
                    assert!(!activated);
                    assert_eq!(seen.last(), Some(&SessionPreparation::LoadCounterPrograms));
                } else {
                    result.unwrap();
                    assert!(activated);
                    let freeze = seen
                        .iter()
                        .position(|step| matches!(step, SessionPreparation::FreezeDeferred(_)))
                        .unwrap();
                    assert!(load < freeze);
                }
            } else {
                result.unwrap();
                assert!(activated);
                assert_eq!(seen, expected_preparation(false));
            }
        }
    }
}

fn expected_preparation_journal(key_sizes: bool) -> Vec<SessionPreparation> {
    use SessionPreparation::*;
    let mut steps = vec![
        ValidatePolicy,
        ValidateRuntime,
        ValidateStopGate,
        ValidatePrograms,
        PublishScope,
        PrepareIdentity,
        PublishDescriptors,
        PublishAsync,
        PublishShapes,
        PublishAttributes,
        PublishObjects,
        PublishJournalClasses,
        FreezePublished,
        SelectScope,
    ];
    steps.extend(
        super::journal::journal_load_programs(key_sizes)
            .into_iter()
            .map(LoadProgram),
    );
    steps.extend([
        LoadImagePrograms,
        FreezeDeferred("CONFIG"),
        FreezeDeferred("DESCRIPTORS"),
        FreezeDeferred("OBJECT_DESCRIPTORS"),
        FreezeDeferred("JOURNAL_CLASSES"),
        PublishTailCalls,
        PrepareEventsDomain,
    ]);
    steps
}

/// Journal roots add class publication immediately before the published
/// freeze, load the swapped pair, and freeze the class array after the
/// loads. The ordinary order is unchanged, and a class-fill failure
/// stops preparation with no activation.
#[test]
fn journal_preparation_orders_classes_before_freeze_and_pair_at_load() {
    let mut ordinary = Vec::new();
    prepare_session_with(false, StaticRoots::Detailed, false, false, |step| {
        ordinary.push(step);
        Ok(())
    })
    .unwrap();
    assert_eq!(ordinary, expected_preparation(false));
    for key_sizes in [false, true] {
        let expected = expected_preparation_journal(key_sizes);
        for unsafe_object in [false, true] {
            let mut seen = Vec::new();
            prepare_session_with(
                unsafe_object,
                StaticRoots::Detailed,
                true,
                key_sizes,
                |step| {
                    seen.push(step);
                    Ok(())
                },
            )
            .unwrap();
            assert_eq!(seen, expected, "key_sizes={key_sizes}");
        }
        let loads: Vec<_> = expected
            .iter()
            .filter_map(|step| match step {
                SessionPreparation::LoadProgram(name) => Some(*name),
                _ => None,
            })
            .collect();
        assert_eq!(
            loads.contains(&"p11_entry_journal_length"),
            key_sizes,
            "key_sizes={key_sizes}: length entry loads iff flagged"
        );
        assert_eq!(
            loads.contains(&"p11_return_journal_length"),
            key_sizes,
            "key_sizes={key_sizes}: length return loads iff flagged"
        );
    }
    let expected = expected_preparation_journal(false);
    let classes = expected
        .iter()
        .position(|step| *step == SessionPreparation::PublishJournalClasses)
        .unwrap();
    let freeze = expected
        .iter()
        .position(|step| *step == SessionPreparation::FreezePublished)
        .unwrap();
    assert_eq!(classes + 1, freeze);
    assert_eq!(
        expected
            .iter()
            .filter(|step| **step == SessionPreparation::PublishJournalClasses)
            .count(),
        1
    );
    let loads: Vec<_> = expected
        .iter()
        .filter_map(|step| match step {
            SessionPreparation::LoadProgram(name) => Some(*name),
            _ => None,
        })
        .collect();
    assert!(loads.contains(&"p11_entry_journal"));
    assert!(loads.contains(&"p11_return_journal"));
    assert!(!loads.contains(&"p11_entry"));
    assert!(!loads.contains(&"p11_return"));
    assert_eq!(
        loads,
        super::journal::journal_expected_programs()
            .into_iter()
            .collect::<Vec<_>>()
    );
    let last_load = expected
        .iter()
        .rposition(|step| matches!(step, SessionPreparation::LoadProgram(_)))
        .unwrap();
    let classes_freeze = expected
        .iter()
        .position(|step| *step == SessionPreparation::FreezeDeferred("JOURNAL_CLASSES"))
        .unwrap();
    assert!(last_load < classes_freeze);
    assert!(!expected.contains(&SessionPreparation::LoadCounterPrograms));
    for fail_classes in [false, true] {
        let mut seen = Vec::new();
        let mut activated = false;
        let preparation = prepare_session_with(false, StaticRoots::Detailed, true, false, |step| {
            seen.push(step);
            if fail_classes && step == SessionPreparation::PublishJournalClasses {
                anyhow::bail!("injected journal class fill failure");
            }
            Ok(())
        });
        let result = activate_after_preparation_with(preparation, || {
            activated = true;
            Ok(())
        });
        if fail_classes {
            assert!(result.is_err());
            assert!(!activated);
            assert_eq!(
                seen.last(),
                Some(&SessionPreparation::PublishJournalClasses)
            );
        } else {
            result.unwrap();
            assert!(activated);
            assert_eq!(seen, expected);
        }
    }
}

/// R-a: without a built production object the Session preparation
/// reports the finite unbuilt reason before any load or attach. The
/// journal-selected configuration instead resolves through the
/// flavor-acceptance twin; ordinary preparation is unchanged above.
#[test]
fn journal_unbuilt_reports_unlinked_through_session_preparation() {
    if env!("P11SCOPE_JOURNAL_ENABLED") == "1" {
        assert_eq!(env!("P11SCOPE_JOURNAL_OUTPUTS"), "journal-v1");
        return;
    }
    let scope = Scope::System;
    let error = Session::prepare_inner_unlinked(
        &scope,
        CapturePolicy::Allowlisted,
        None,
        None,
        None,
        AttachBackend::Singles,
        None,
        None,
        Some(&journal::JournalSpec { key_sizes: false }),
        false,
        false,
        None,
    )
    .err()
    .expect("unbuilt journal preparation refuses");
    assert!(
        format!("{error:#}").contains("journal-pair-unavailable-in-build"),
        "{error:#}"
    );
}

/// R-b: corrupt journal object bytes refuse the Session before any
/// load, naming the journal flavor.
#[test]
fn journal_pair_load_error_refuses_session_before_any_load() {
    let scope = Scope::System;
    let prepared = journal::JournalPreparation {
        object: b"not an ELF object",
        key_sizes: false,
    };
    let error = Session::prepare_inner_unlinked_with_object(
        &scope,
        CapturePolicy::Allowlisted,
        None,
        None,
        None,
        AttachBackend::Singles,
        None,
        None,
        Some(prepared),
        false,
        false,
        None,
    )
    .err()
    .expect("corrupt journal bytes refuse");
    let text = format!("{error:#}");
    assert!(
        text.contains("cannot determine journal BPF object flavor"),
        "{text}"
    );
}

/// R-c: journal bytes without the pair refuse with both roots named.
/// Ordinary bytes are the durable partial-attach fixture: they parse
/// but carry neither journal root.
#[test]
fn journal_pair_missing_from_inventory_refuses_with_named_roots() {
    let scope = Scope::System;
    let prepared = journal::JournalPreparation {
        object: crate::EBPF_OBJECT,
        key_sizes: false,
    };
    let error = Session::prepare_inner_unlinked_with_object(
        &scope,
        CapturePolicy::Allowlisted,
        None,
        None,
        None,
        AttachBackend::Singles,
        None,
        None,
        Some(prepared),
        false,
        false,
        None,
    )
    .err()
    .expect("pair-less journal bytes refuse");
    let text = format!("{error:#}");
    assert!(text.contains("missing journal roots"), "{text}");
    assert!(text.contains("p11_entry_journal"), "{text}");
    assert!(text.contains("p11_return_journal"), "{text}");
}

/// Counter and journal preparations are mutually exclusive: the
/// combination refuses before either preparation acquires resources.
#[test]
fn journal_and_counter_preparations_refuse_together() {
    use crate::semantics_edge::resources::SemanticResourcePool;
    use p11scope_ebpf_common::CounterMode;
    let pool = SemanticResourcePool::reference_limit(64 * 1024 * 1024);
    let zero = counter_banks::BankReservation {
        retained_bytes: 0,
        transient_bytes: 0,
        metadata_bytes: 0,
        file_descriptors: 0,
    };
    let counter = counter_banks::CounterSpec::new(CounterMode::Counts, zero, pool.reserver());
    let scope = Scope::System;
    let error = Session::prepare_inner_unlinked(
        &scope,
        CapturePolicy::Allowlisted,
        None,
        None,
        None,
        AttachBackend::Singles,
        None,
        Some(&counter),
        Some(&journal::JournalSpec { key_sizes: false }),
        false,
        false,
        None,
    )
    .err()
    .expect("counter/journal combination refuses");
    assert!(
        format!("{error:#}").contains("journal preparation refuses alongside counter preparation"),
        "{error:#}"
    );
}

/// The counter/journal combination refuses inside the Session start
/// before any flavor parse: even corrupt journal bytes report the
/// combination, never a parse error.
#[test]
fn journal_and_counter_policy_refuse_before_any_flavor_parse() {
    use p11scope_ebpf_common::CounterMode;
    let scope = Scope::System;
    let prepared = journal::JournalPreparation {
        object: b"not an ELF object",
        key_sizes: false,
    };
    let error = Session::prepare_inner_unlinked_with_object(
        &scope,
        CapturePolicy::Counter(CounterMode::Counts),
        None,
        None,
        None,
        AttachBackend::Singles,
        None,
        None,
        Some(prepared),
        false,
        false,
        None,
    )
    .err()
    .expect("counter policy with journal bytes refuses");
    assert!(
        format!("{error:#}").contains("journal preparation refuses alongside counter preparation"),
        "{error:#}"
    );
}

#[test]
fn preparation_contract_runs_every_phase_successfully() {
    for unsafe_object in [false, true] {
        let mut seen = Vec::new();
        prepare_session_with(unsafe_object, StaticRoots::Detailed, false, false, |step| {
            seen.push(step);
            Ok(())
        })
        .unwrap();
        assert_eq!(seen, expected_preparation(unsafe_object));
    }
}

#[test]
fn successful_preparation_reaches_actual_lifecycle_activation() {
    for unsafe_object in [false, true] {
        let expected = expected_preparation(unsafe_object);
        let mut preparation = Vec::new();
        let mut activation_calls = 0;
        let mut attach_calls = Vec::new();
        let preparation_result =
            prepare_session_with(unsafe_object, StaticRoots::Detailed, false, false, |step| {
                preparation.push(step);
                Ok(())
            });
        let (events_domain, links) = activate_after_preparation_with(preparation_result, || {
            assert_eq!(preparation, expected);
            activation_calls += 1;
            let links = attach_lifecycle_with(
                &mut attach_calls,
                |calls, program| {
                    calls.push(program);
                    Ok(program)
                },
                |_, _, _| Ok(()),
            )?;
            Ok(("events-domain", links))
        })
        .unwrap();

        assert_eq!(events_domain, "events-domain");
        assert_eq!(activation_calls, 1);
        assert_eq!(
            attach_calls,
            ["sched_process_exec", "sched_process_exit", "task_newtask"]
        );
        assert_eq!(
            links,
            ["sched_process_exec", "sched_process_exit", "task_newtask"]
        );
    }
}

#[test]
fn preparation_contract_preserves_each_error_and_stops_later_operations() {
    #[derive(Debug)]
    struct Injected(usize);
    impl std::fmt::Display for Injected {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "injected phase {}", self.0)
        }
    }
    impl std::error::Error for Injected {}
    for unsafe_object in [false, true] {
        let expected = expected_preparation(unsafe_object);
        for fail in 0..expected.len() {
            let mut seen = Vec::new();
            let mut activation_calls = 0;
            let mut attach_calls = 0;
            let preparation_result =
                prepare_session_with(unsafe_object, StaticRoots::Detailed, false, false, |step| {
                    seen.push(step);
                    if seen.len() == fail + 1 {
                        return Err(Injected(fail).into());
                    }
                    Ok(())
                });
            let error = activate_after_preparation_with(preparation_result, || {
                activation_calls += 1;
                attach_lifecycle_with(
                    &mut attach_calls,
                    |calls, _| {
                        *calls += 1;
                        Ok(())
                    },
                    |_, _, _| Ok(()),
                )
            })
            .unwrap_err();
            assert_eq!(seen, expected[..=fail]);
            assert_eq!(activation_calls, 0);
            assert_eq!(attach_calls, 0);
            assert_eq!(error.downcast_ref::<Injected>().unwrap().0, fail);
            assert_eq!(error.to_string(), format!("injected phase {fail}"));
        }
    }
}

#[test]
fn successful_preparation_preserves_typed_activation_failure() {
    #[derive(Debug)]
    struct ActivationFailure;
    impl std::fmt::Display for ActivationFailure {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("typed activation failure")
        }
    }
    impl std::error::Error for ActivationFailure {}

    for unsafe_object in [false, true] {
        let mut activation_calls = 0;
        let preparation =
            prepare_session_with(unsafe_object, StaticRoots::Detailed, false, false, |_| {
                Ok(())
            });
        let result: Result<()> = activate_after_preparation_with(preparation, || {
            activation_calls += 1;
            Err(ActivationFailure.into())
        });
        let error = result.unwrap_err();
        assert_eq!(activation_calls, 1);
        assert!(error.downcast_ref::<ActivationFailure>().is_some());
        assert_eq!(error.to_string(), "typed activation failure");
    }
}

#[derive(Debug, PartialEq, Eq)]
enum TailOperation {
    Write(u32),
    Read(u32),
    Freeze,
}

#[test]
fn tail_contract_writes_reads_exact_ids_then_freezes() {
    let mut seen = Vec::new();
    publish_tail_calls_with(
        &mut seen,
        701,
        |seen, slot| {
            seen.push(TailOperation::Write(slot));
            Ok(())
        },
        |seen, slot| {
            seen.push(TailOperation::Read(slot));
            Ok(if slot == 0 { Some(701) } else { None })
        },
        |seen| {
            seen.push(TailOperation::Freeze);
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(
        seen,
        vec![
            TailOperation::Write(0),
            TailOperation::Read(0),
            TailOperation::Read(1),
            TailOperation::Freeze,
        ]
    );
}

#[test]
fn pair_contract_writes_reads_exact_id_then_freezes() {
    let mut seen = Vec::new();
    publish_pair_calls_with(
        &mut seen,
        902,
        |seen, slot| {
            seen.push(TailOperation::Write(slot));
            Ok(())
        },
        |seen, slot| {
            seen.push(TailOperation::Read(slot));
            assert_eq!(slot, 0);
            Ok(Some(902))
        },
        |seen| {
            seen.push(TailOperation::Freeze);
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(
        seen,
        vec![
            TailOperation::Write(0),
            TailOperation::Read(0),
            TailOperation::Freeze,
        ]
    );
}

#[test]
fn tail_contract_rejects_absence_wrong_ids_and_occupied_retired_slot_before_freeze() {
    for (worker_read, retired_read, message, reads) in [
        (None, None, "worker", vec![0]),
        (Some(700), None, "worker", vec![0]),
        (Some(701), Some(902), "retired", vec![0, 1]),
    ] {
        let mut seen = Vec::new();
        let error = publish_tail_calls_with(
            &mut seen,
            701,
            |_, _| Ok(()),
            |seen, slot| {
                seen.push(slot);
                Ok(if slot == 0 { worker_read } else { retired_read })
            },
            |_| panic!("inexact readback must not freeze"),
        )
        .unwrap_err();
        assert!(error.to_string().contains(message), "{error}");
        assert_eq!(seen, reads);
    }
}

#[test]
fn pair_contract_rejects_absence_and_wrong_id_before_freeze() {
    for (second_read, reads) in [(None, vec![0]), (Some(903), vec![0])] {
        let mut seen = Vec::new();
        let error = publish_pair_calls_with(
            &mut seen,
            902,
            |_, _| Ok(()),
            |seen, slot| {
                seen.push(slot);
                Ok(second_read)
            },
            |_| panic!("inexact readback must not freeze"),
        )
        .unwrap_err();
        assert!(error.to_string().contains("template-second"), "{error}");
        assert_eq!(seen, reads);
    }
}

#[test]
fn tail_contract_distinguishes_empty_retired_slot_from_lookup_failure() {
    for errno in [libc::ENOENT, libc::EPERM, libc::EIO] {
        let mut frozen = false;
        let result = publish_tail_calls_with(
            &mut frozen,
            701,
            |_, _| Ok(()),
            |_, slot| {
                program_array_lookup_result(
                    "TAIL_CALLS",
                    slot,
                    701,
                    if slot == 0 {
                        Ok(())
                    } else {
                        Err(io::Error::from_raw_os_error(errno))
                    },
                )
            },
            |frozen| {
                *frozen = true;
                Ok(())
            },
        );
        if errno == libc::ENOENT {
            result.unwrap();
            assert!(frozen);
        } else {
            let error = result.unwrap_err();
            assert_eq!(
                error.downcast_ref::<io::Error>().unwrap().raw_os_error(),
                Some(errno)
            );
            assert_eq!(error.to_string(), "reading back TAIL_CALLS[1]");
            assert!(!frozen);
        }
    }
}

#[test]
fn pair_contract_distinguishes_missing_slot_from_lookup_failure() {
    for errno in [libc::ENOENT, libc::EPERM, libc::EIO] {
        let mut frozen = false;
        let result = publish_pair_calls_with(
            &mut frozen,
            902,
            |_, _| Ok(()),
            |_, slot| {
                program_array_lookup_result(
                    "PAIR_CALLS",
                    slot,
                    902,
                    Err(io::Error::from_raw_os_error(errno)),
                )
            },
            |frozen| {
                *frozen = true;
                Ok(())
            },
        );
        let error = result.unwrap_err();
        assert!(!frozen);
        if errno == libc::ENOENT {
            assert!(error.to_string().contains("template-second"), "{error}");
        } else {
            assert_eq!(
                error.downcast_ref::<io::Error>().unwrap().raw_os_error(),
                Some(errno)
            );
            assert_eq!(error.to_string(), "reading back PAIR_CALLS[0]");
        }
    }
}

#[test]
fn tail_contract_preserves_every_io_failure_and_stops() {
    let expected = [
        TailOperation::Write(0),
        TailOperation::Read(0),
        TailOperation::Read(1),
        TailOperation::Freeze,
    ];
    for fail in 0..expected.len() {
        let mut seen = Vec::new();
        let record = |seen: &mut Vec<TailOperation>, op| -> Result<()> {
            seen.push(op);
            if seen.len() == fail + 1 {
                bail!("injected tail I/O failure {fail}");
            }
            Ok(())
        };
        let error = publish_tail_calls_with(
            &mut seen,
            701,
            |seen, slot| record(seen, TailOperation::Write(slot)),
            |seen, slot| {
                record(seen, TailOperation::Read(slot))?;
                Ok(if slot == 0 { Some(701) } else { None })
            },
            |seen| record(seen, TailOperation::Freeze),
        )
        .unwrap_err();
        assert_eq!(seen, expected[..=fail]);
        assert_eq!(
            error.to_string(),
            format!("injected tail I/O failure {fail}")
        );
    }
}

#[test]
fn pair_contract_preserves_every_io_failure_and_stops() {
    let expected = [
        TailOperation::Write(0),
        TailOperation::Read(0),
        TailOperation::Freeze,
    ];
    for fail in 0..expected.len() {
        let mut seen = Vec::new();
        let record = |seen: &mut Vec<TailOperation>, op| -> Result<()> {
            seen.push(op);
            if seen.len() == fail + 1 {
                bail!("injected pair I/O failure {fail}");
            }
            Ok(())
        };
        let error = publish_pair_calls_with(
            &mut seen,
            902,
            |seen, slot| record(seen, TailOperation::Write(slot)),
            |seen, slot| {
                record(seen, TailOperation::Read(slot))?;
                Ok(Some(902))
            },
            |seen| record(seen, TailOperation::Freeze),
        )
        .unwrap_err();
        assert_eq!(seen, expected[..=fail]);
        assert_eq!(
            error.to_string(),
            format!("injected pair I/O failure {fail}")
        );
    }
}

#[test]
fn aya_cookie_contract_preserves_both_words_through_return_first_scheduling() {
    let mut first = test_slot(0x1020_3040);
    first.descriptor_index = 0x5060_7080;
    first.file_offset = 0x1234_5678_9abc;
    let mut second = test_slot(0xa1b2_c3d4);
    second.descriptor_index = 0xe5f6_0718;
    second.file_offset = 0x9876_5432_1000;
    for fail_return in [false, true] {
        let mut seen = Vec::new();
        let outcome = attach_targets_with(
            &[first.clone(), second.clone()],
            CapturePolicy::Allowlisted,
            false,
            |_| Ok(ElfAbi::Lp64),
            |program, slot, point| {
                let UProbeAttachLocation::AbsoluteOffset(offset) = point.location else {
                    panic!("slot attaches must retain the concrete file offset");
                };
                seen.push((program, slot.index, offset, point.cookie));
                if fail_return && program == "p11_return" && slot.index == 0x1020_3040 {
                    bail!("return refused");
                }
                Ok(())
            },
            |_| Some(10),
        )
        .unwrap();
        let mut expected = vec![
            (
                "p11_return",
                0x1020_3040,
                0x1234_5678_9abc,
                Some(0x5060_7080_1020_3040),
            ),
            (
                "p11_return",
                0xa1b2_c3d4,
                0x9876_5432_1000,
                Some(0xe5f6_0718_a1b2_c3d4),
            ),
        ];
        if !fail_return {
            expected.push((
                "p11_entry",
                0x1020_3040,
                0x1234_5678_9abc,
                Some(0x5060_7080_1020_3040),
            ));
        }
        expected.push((
            "p11_entry",
            0xa1b2_c3d4,
            0x9876_5432_1000,
            Some(0xe5f6_0718_a1b2_c3d4),
        ));
        assert_eq!(seen, expected);
        assert_eq!(outcome.failures.len(), usize::from(fail_return));
    }
}

#[derive(Default)]
struct DescriptorPublicationIo {
    writes: Vec<(u32, SlotSemantics)>,
    read_calls: usize,
}

#[test]
fn descriptor_publication_writes_the_full_fixed_inventory_then_reads_it_once() {
    let mut io = DescriptorPublicationIo::default();

    publish_descriptors(
        &mut io,
        |io, index, value| {
            io.writes.push((index, value));
            Ok(())
        },
        |io| {
            io.read_calls += 1;
            Ok(io.writes.iter().map(|(_, value)| *value).collect())
        },
    )
    .unwrap();

    assert_eq!(io.writes.len(), 105);
    assert_eq!(io.read_calls, 1);
    assert_eq!(
        io.writes,
        crate::kinds::DESCRIPTORS
            .iter()
            .copied()
            .enumerate()
            .map(|(index, value)| (index as u32, value))
            .collect::<Vec<_>>()
    );
}

#[test]
fn descriptor_publication_stops_at_each_injected_write_failure() {
    for failed_index in [0, 52, 104] {
        let mut io = DescriptorPublicationIo::default();

        let error = publish_descriptors(
            &mut io,
            |io, index, value| {
                io.writes.push((index, value));
                if index == failed_index {
                    anyhow::bail!("injected descriptor write failure at {index}");
                }
                Ok(())
            },
            |io| {
                io.read_calls += 1;
                Ok(Vec::new())
            },
        )
        .unwrap_err();

        assert_eq!(
            error.to_string(),
            format!("injected descriptor write failure at {failed_index}")
        );
        assert_eq!(
            io.writes
                .iter()
                .map(|(index, _)| *index)
                .collect::<Vec<_>>(),
            (0..=failed_index).collect::<Vec<_>>()
        );
        assert_eq!(io.read_calls, 0);
    }
}

#[test]
fn descriptor_publication_preserves_read_failure() {
    let mut io = DescriptorPublicationIo::default();

    let error = publish_descriptors(
        &mut io,
        |io, index, value| {
            io.writes.push((index, value));
            Ok(())
        },
        |io| {
            io.read_calls += 1;
            anyhow::bail!("injected descriptor read failure")
        },
    )
    .unwrap_err();

    assert_eq!(error.to_string(), "injected descriptor read failure");
    assert_eq!(io.writes.len(), 105);
    assert_eq!(io.read_calls, 1);
}

#[test]
fn descriptor_publication_rejects_every_inexact_readback_shape() {
    let expected = crate::kinds::DESCRIPTORS.to_vec();
    let mut missing = expected.clone();
    missing.pop();
    let mut extra = expected.clone();
    extra.push(SlotSemantics::COUNT_ONLY);
    let mut different = expected.clone();
    different[52].operations ^= 1;

    for actual in [missing, extra, different] {
        let mut io = DescriptorPublicationIo::default();
        let error = publish_descriptors(
            &mut io,
            |io, index, value| {
                io.writes.push((index, value));
                Ok(())
            },
            |io| {
                io.read_calls += 1;
                Ok(actual)
            },
        )
        .unwrap_err();

        assert_eq!(
            error.to_string(),
            "DESCRIPTORS exact readback differs from the fixed inventory"
        );
        assert_eq!(io.writes.len(), 105);
        assert_eq!(io.read_calls, 1);
    }
}

#[test]
fn rdonly_arrays_with_many_entries_freeze_only_after_programs_load() {
    // A frozen BPF_F_RDONLY_PROG array makes the verifier constant-fold
    // constant-offset reads of it, and the kernel's
    // `array_map_direct_value_addr()` refuses any array with
    // `max_entries != 1` with its internal ENOTSUPP. That reaches userspace
    // as a bare `os error 524` from BPF_PROG_LOAD with no rejection
    // message, and it is invisible on kernels new enough to have dropped
    // the restriction, so no dev-machine gate catches it. W3's `02eedbd`
    // took CONFIG from 1 to 2 entries and broke every kernel below ~7.0.
    for (name, meta) in BASE_POLICY_MAPS {
        let trips_the_kernel = matches!(meta.map_type, MapType::Array)
            && meta.flags & BPF_F_RDONLY_PROG != 0
            && meta.max_entries != 1;
        assert!(
            !trips_the_kernel || defers_freeze_until_loaded(name, &meta),
            "{name} is a frozen read-only array with {} entries, so freezing it \
                 before the programs load makes BPF_PROG_LOAD fail with ENOTSUPP",
            meta.max_entries
        );
    }
    // Pinned, not derived: bumping a max_entries from 1, or adding a
    // read-only array, silently moves a map across this boundary. Making
    // that edit fail here forces it to be a deliberate one.
    let deferred: Vec<&str> = BASE_POLICY_MAPS
        .iter()
        .filter(|(name, meta)| defers_freeze_until_loaded(name, meta))
        .map(|(name, _)| *name)
        .collect();
    assert_eq!(
        deferred,
        [
            "CONFIG",
            "DESCRIPTORS",
            TAIL_POLICY_MAP,
            "OBJECT_DESCRIPTORS"
        ]
    );
    // PAIR_CALLS is the only feature map populated after the load, so it
    // is the only one that defers its freeze past publication.
    let deferred_feature: Vec<&str> = FEATURE_POLICY_MAPS
        .iter()
        .filter(|(name, meta)| defers_freeze_until_loaded(name, meta))
        .map(|(name, _)| *name)
        .collect();
    assert_eq!(deferred_feature, [PAIR_POLICY_MAP]);
}

#[test]
fn dynamic_export_sequence_retains_partial_success_and_cleans_up_once() {
    let mut failed = DynamicAttachEvidence::default();
    let mut state = Vec::new();
    assert_eq!(
        attach_dynamic_export_with(
            &mut state,
            &mut failed,
            false,
            |state, is_return| {
                state.push(if is_return { "return" } else { "entry" });
                Err::<u8, _>("return failed")
            },
            |state, _| state.push("cleanup"),
        ),
        Err("return failed")
    );
    assert!(!failed.perf_successful());
    assert!(!failed.multi_successful());
    assert_eq!(state, ["return"]);

    let mut evidence = DynamicAttachEvidence::default();
    state.clear();
    assert_eq!(
        attach_dynamic_export_with(
            &mut state,
            &mut evidence,
            true,
            |state, is_return| {
                state.push(if is_return { "return" } else { "entry" });
                if is_return {
                    Ok(1)
                } else {
                    Err("entry failed")
                }
            },
            |state, _| state.push("cleanup"),
        ),
        Err("entry failed")
    );
    assert_eq!(state, ["return", "entry", "cleanup"]);
    assert!(!evidence.perf_successful());
    assert!(evidence.multi_successful());
}

#[test]
fn individual_dynamic_attach_records_lifetime_success() {
    let mut evidence = DynamicAttachEvidence::default();
    let mut state = ();
    assert_eq!(
        record_dynamic_attach_with(&mut state, &mut evidence, false, |_| Ok::<_, &str>(2)),
        Ok(2)
    );
    assert!(evidence.perf_successful());
    assert!(!evidence.multi_successful());
}

/// The mechanisms label must name the attach type that actually armed
/// each dynamic probe: perf singles stay `per-offset`, uprobe-multi
/// links join `uprobe-multi`. One sticky bit cannot say which.
#[test]
fn dynamic_attach_evidence_splits_perf_from_multi() {
    let mut evidence = DynamicAttachEvidence::default();
    let mut state = ();
    assert!(!evidence.perf_successful());
    assert!(!evidence.multi_successful());
    assert_eq!(
        record_dynamic_attach_with(&mut state, &mut evidence, false, |_| Ok::<_, &str>(2)),
        Ok(2)
    );
    assert!(evidence.perf_successful());
    assert!(!evidence.multi_successful());
    assert_eq!(
        record_dynamic_attach_with(&mut state, &mut evidence, true, |_| Ok::<_, &str>(3)),
        Ok(3)
    );
    assert!(evidence.perf_successful());
    assert!(evidence.multi_successful());
}
use p11scope_ebpf_common::{ARG_NONE, SlotSemantics};
use std::io;

mod slot_fixtures;
use slot_fixtures::{group_member_indices, group_slot, group_targets, grouped_offset, test_slot};

#[test]
fn groups_split_by_attach_path_and_entry_program() {
    let slots = vec![
        group_slot(0, 1, SlotSemantics::COUNT_ONLY),
        group_slot(1, 1, SlotSemantics::COUNT_ONLY),
        group_slot(2, 2, SlotSemantics::COUNT_ONLY),
        group_slot(3, 2, SlotSemantics::COUNT_ONLY),
    ];
    let targets = group_targets(&[
        (0, "/a.so", ElfAbi::Lp64),
        (1, "/a.so", ElfAbi::Lp64),
        (2, "/b.so", ElfAbi::Lp64),
        (3, "/b.so", ElfAbi::Ilp32),
    ]);
    let groups = group_static_slots(&slots, CapturePolicy::Allowlisted, true, &targets);
    assert_eq!(groups.len(), 3);
    assert_eq!(groups[0].path, PathBuf::from("/a.so"));
    assert_eq!(groups[0].entry_program, "p11_entry");
    assert_eq!(group_member_indices(&groups[0]), vec![0, 1]);
    assert_eq!(groups[1].path, PathBuf::from("/b.so"));
    assert_eq!(groups[1].entry_program, "p11_entry");
    assert_eq!(group_member_indices(&groups[1]), vec![2]);
    assert_eq!(groups[2].path, PathBuf::from("/b.so"));
    assert_eq!(groups[2].entry_program, "p11_entry_ia32");
    assert_eq!(group_member_indices(&groups[2]), vec![3]);
    for group in &groups {
        for member in &group.members {
            assert_eq!(member.offset, member.slot.file_offset);
            assert_eq!(
                member.cookie,
                attach_cookie(member.slot.index, member.slot.descriptor_index)
            );
        }
    }
}

#[test]
fn groups_sort_scrambled_members_deterministically() {
    let slots = vec![
        group_slot(3, 2, SlotSemantics::COUNT_ONLY),
        group_slot(0, 1, SlotSemantics::COUNT_ONLY),
        group_slot(2, 2, SlotSemantics::COUNT_ONLY),
        group_slot(1, 1, SlotSemantics::COUNT_ONLY),
    ];
    let targets = group_targets(&[
        (0, "/a.so", ElfAbi::Lp64),
        (1, "/a.so", ElfAbi::Lp64),
        (2, "/b.so", ElfAbi::Lp64),
        (3, "/b.so", ElfAbi::Lp64),
    ]);
    let groups = group_static_slots(&slots, CapturePolicy::Allowlisted, false, &targets);
    assert_eq!(groups.len(), 2);
    assert_eq!(group_member_indices(&groups[0]), vec![0, 1]);
    assert_eq!(group_member_indices(&groups[1]), vec![2, 3]);
}

type MockLink = Vec<(u64, u64)>;

type MockCall = (String, bool, Vec<(u64, u64)>);
type MockFail = dyn Fn(&str, &[(u64, u64)], bool) -> Option<io::Error>;

struct MockGroup {
    calls: std::cell::RefCell<Vec<MockCall>>,
    fail: Box<MockFail>,
}

impl MockGroup {
    fn leaf(
        &self,
    ) -> impl FnMut(&'static str, &Path, &[(u64, u64)], bool) -> io::Result<MockLink> + '_ {
        |program, path, sites, is_return| {
            self.calls
                .borrow_mut()
                .push((program.to_string(), is_return, sites.to_vec()));
            if let Some(error) = (self.fail)(path.to_str().unwrap(), sites, is_return) {
                return Err(error);
            }
            Ok(sites.to_vec())
        }
    }

    fn programs_called(&self) -> Vec<(String, bool)> {
        self.calls
            .borrow()
            .iter()
            .map(|(program, is_return, _)| (program.clone(), *is_return))
            .collect()
    }
}

fn two_groups() -> (Vec<crate::plan::Slot>, BTreeMap<u32, (PathBuf, ElfAbi)>) {
    let slots = vec![
        group_slot(0, 1, SlotSemantics::COUNT_ONLY),
        group_slot(1, 1, SlotSemantics::COUNT_ONLY),
        group_slot(2, 2, SlotSemantics::COUNT_ONLY),
        group_slot(3, 2, SlotSemantics::COUNT_ONLY),
    ];
    let targets = group_targets(&[
        (0, "/a.so", ElfAbi::Lp64),
        (1, "/a.so", ElfAbi::Lp64),
        (2, "/b.so", ElfAbi::Lp64),
        (3, "/b.so", ElfAbi::Lp64),
    ]);
    (slots, targets)
}

#[test]
fn multi_all_good_links_return_before_entry_per_group() {
    let (slots, targets) = two_groups();
    let groups = group_static_slots(&slots, CapturePolicy::Allowlisted, false, &targets);
    assert_eq!(groups.len(), 2);
    let mock = MockGroup {
        calls: std::cell::RefCell::new(Vec::new()),
        fail: Box::new(|_, _, _| None),
    };
    let (bundles, outcome) = attach_target_groups_with(&groups, |_| Some(7), mock.leaf()).unwrap();
    assert_eq!(bundles.len(), 4);
    for bundle in &bundles {
        assert_eq!(bundle.links.len(), 1);
        assert_eq!(bundle.slots.len(), 2);
    }
    assert_eq!(bundles[0].program, "p11_return");
    assert_eq!(bundles[1].program, "p11_entry");
    assert_eq!(bundles[2].program, "p11_return");
    assert_eq!(bundles[3].program, "p11_entry");
    assert_eq!(outcome.successful.len(), 8);
    assert!(outcome.failures.is_empty());
    assert!(!outcome.exhausted);
    assert_eq!(outcome.completed.len(), 4);
    assert!(
        outcome.completed.iter().all(|(_, at)| *at == Some(7)),
        "completed carries the clock"
    );
    assert_eq!(mock.calls.borrow().len(), 4);
    let called: Vec<(String, bool)> = mock.programs_called();
    let called: Vec<(&str, bool)> = called.iter().map(|(p, r)| (p.as_str(), *r)).collect();
    assert_eq!(
        called,
        vec![
            ("p11_return", true),
            ("p11_entry", false),
            ("p11_return", true),
            ("p11_entry", false),
        ]
    );
}

#[test]
fn multi_poison_return_refusal_skips_entry_for_that_member() {
    let (slots, targets) = two_groups();
    let groups = group_static_slots(&slots, CapturePolicy::Allowlisted, false, &targets);
    let poison = grouped_offset(&groups, 1);
    let mock = MockGroup {
        calls: std::cell::RefCell::new(Vec::new()),
        fail: Box::new(move |_, sites, is_return| {
            if is_return && sites.iter().any(|(offset, _)| *offset == poison) {
                Some(io::Error::from_raw_os_error(libc::EINVAL))
            } else {
                None
            }
        }),
    };
    let (bundles, outcome) = attach_target_groups_with(&groups, |_| Some(7), mock.leaf()).unwrap();
    assert_eq!(outcome.successful.len(), 6);
    assert_eq!(outcome.failures.len(), 1);
    assert_eq!(outcome.failures[0].0, 1);
    assert!(
        outcome.failures[0]
            .1
            .starts_with("p11_return at /a.so+0x18: ")
    );
    assert_eq!(outcome.completed.len(), 3);
    // Entry never saw the refused member's offset.
    for (program, is_return, sites) in mock.calls.borrow().iter() {
        if program == "p11_entry" && !is_return {
            assert!(
                sites.iter().all(|(offset, _)| *offset != poison),
                "entry must exclude return-refused members"
            );
        }
    }
    let return_a = bundles.iter().find(|b| b.program == "p11_return").unwrap();
    assert_eq!(return_a.slots, vec![0]);
}

#[test]
fn multi_entry_poison_leaves_return_and_records_entry_failure() {
    let (slots, targets) = two_groups();
    let groups = group_static_slots(&slots, CapturePolicy::Allowlisted, false, &targets);
    let poison = grouped_offset(&groups, 3);
    let mock = MockGroup {
        calls: std::cell::RefCell::new(Vec::new()),
        fail: Box::new(move |_, sites, is_return| {
            if !is_return && sites.iter().any(|(offset, _)| *offset == poison) {
                Some(io::Error::from_raw_os_error(libc::EINVAL))
            } else {
                None
            }
        }),
    };
    let (bundles, outcome) = attach_target_groups_with(&groups, |_| Some(7), mock.leaf()).unwrap();
    assert_eq!(outcome.successful.len(), 7);
    assert_eq!(outcome.failures.len(), 1);
    assert_eq!(outcome.failures[0].0, 3);
    assert!(
        outcome.failures[0]
            .1
            .starts_with("p11_entry at /b.so+0x28: ")
    );
    assert_eq!(outcome.completed.len(), 3);
    // The return endpoint stays successful without its entry.
    assert!(outcome.successful.contains(&(3, ProbeSide::Return)));
    assert!(!outcome.successful.contains(&(3, ProbeSide::Entry)));
    assert_eq!(bundles.len(), 4);
}

#[test]
fn multi_permission_error_fails_the_side_and_continues() {
    let (slots, targets) = two_groups();
    let groups = group_static_slots(&slots, CapturePolicy::Allowlisted, false, &targets);
    let mock = MockGroup {
        calls: std::cell::RefCell::new(Vec::new()),
        fail: Box::new(|path, _, _| {
            if path == "/a.so" {
                Some(io::Error::from_raw_os_error(libc::EPERM))
            } else {
                None
            }
        }),
    };
    let (bundles, outcome) = attach_target_groups_with(&groups, |_| Some(7), mock.leaf()).unwrap();
    // Group /a.so refused wholesale (one fail-fast attempt, no entry
    // attempts); group /b.so attached fully.
    let calls = mock.calls.borrow();
    assert_eq!(calls.len(), 3);
    for (program, _, sites) in calls.iter() {
        if program == "p11_entry" {
            assert!(
                sites.iter().all(|(offset, _)| *offset >= 0x20),
                "no entry attempts for the refused group"
            );
        }
    }
    assert_eq!(outcome.successful.len(), 4);
    assert_eq!(outcome.failures.len(), 2);
    assert_eq!(bundles.len(), 2);
    assert!(bundles.iter().all(|b| b.slots == vec![2, 3]));
}

#[test]
fn multi_exhaustion_ends_the_run_with_a_summary() {
    let (slots, targets) = two_groups();
    let groups = group_static_slots(&slots, CapturePolicy::Allowlisted, false, &targets);
    let mock = MockGroup {
        calls: std::cell::RefCell::new(Vec::new()),
        fail: Box::new(|_, _, is_return| {
            if !is_return {
                Some(io::Error::from_raw_os_error(libc::EMFILE))
            } else {
                None
            }
        }),
    };
    let (bundles, outcome) = attach_target_groups_with(&groups, |_| Some(7), mock.leaf()).unwrap();
    assert!(outcome.exhausted);
    // The summary first, then slot 1 (return-only) and the unattempted
    // group's slots 2 and 3, each failed explicitly.
    assert_eq!(
        outcome
            .failures
            .iter()
            .map(|(slot, _)| *slot)
            .collect::<Vec<_>>(),
        [0, 1, 2, 3]
    );
    assert_eq!(outcome.failures[0].0, 0);
    assert_eq!(
        outcome.failures[0].1,
        "fd table exhausted attaching slot 0 (2 endpoints across 1 links); \
             raise RLIMIT_NOFILE (ulimit -n) and retry"
    );
    // Partial links are kept; later groups are never attempted.
    assert_eq!(bundles.len(), 1);
    assert_eq!(bundles[0].program, "p11_return");
    assert!(
        mock.calls
            .borrow()
            .iter()
            .all(|(_, _, sites)| sites.len() <= 2)
    );
    assert_eq!(outcome.successful.len(), 2);
    assert!(outcome.completed.is_empty());
}

#[test]
fn multi_exhaustion_fails_every_unfinished_member_explicitly() {
    for (failed_path, failed_return, expected_failures, expected_completed) in [
        ("/a.so", true, vec![0, 1, 2, 3], vec![]),
        ("/a.so", false, vec![0, 1, 2, 3], vec![]),
        ("/b.so", true, vec![2, 3], vec![0, 1]),
        ("/b.so", false, vec![2, 3], vec![0, 1]),
    ] {
        let case = format!("{failed_path} return={failed_return}");
        let (slots, targets) = two_groups();
        let groups = group_static_slots(&slots, CapturePolicy::Allowlisted, false, &targets);
        let mock = MockGroup {
            calls: std::cell::RefCell::new(Vec::new()),
            fail: Box::new(move |path, _, is_return| {
                (path == failed_path && is_return == failed_return)
                    .then(|| io::Error::from_raw_os_error(libc::EMFILE))
            }),
        };
        let (bundles, outcome) =
            attach_target_groups_with(&groups, |_| Some(7), mock.leaf()).unwrap();
        assert!(outcome.exhausted, "{case}");
        let failed: Vec<u32> = outcome.failures.iter().map(|(slot, _)| *slot).collect();
        let completed: Vec<u32> = outcome.completed.iter().map(|(slot, _)| *slot).collect();
        assert_eq!(failed, expected_failures, "{case}");
        assert_eq!(completed, expected_completed, "{case}");
        assert!(
            outcome.failures[0]
                .1
                .starts_with(&format!("fd table exhausted attaching slot {}", failed[0])),
            "{case}: {}",
            outcome.failures[0].1
        );
        for (slot, reason) in &outcome.failures[1..] {
            assert!(
                reason.contains(&format!("before slot {slot} was fully attached")),
                "{case}: slot {slot} must fail explicitly: {reason}"
            );
        }
        // A kept bundle belongs wholly to completed or wholly to failed
        // members, so callers detach it whole without a group rebuild.
        for bundle in &bundles {
            let all_completed = bundle.slots.iter().all(|slot| completed.contains(slot));
            let all_failed = bundle.slots.iter().all(|slot| failed.contains(slot));
            assert!(
                all_completed || all_failed,
                "{case}: split bundle {:?}",
                bundle.slots
            );
        }
    }
}

#[test]
fn counter_bank_multi_diagnostics_stay_within_precharged_utf8_bound() {
    let path = Path::new("/proc/self/fd/2147483647");
    for program in ["p11_counter_bank_entry", "p11_counter_bank_return"] {
        for errno in [i32::MIN, libc::EMFILE, i32::MAX] {
            let message = group_site_failure(
                program,
                path,
                u64::MAX,
                &io::Error::from_raw_os_error(errno),
            );
            assert!(message.starts_with(program));
            assert!(message.contains("/proc/self/fd/2147483647+0xffffffffffffffff"));
            assert!(message.ends_with(&format!("errno {errno}")));
            assert!(message.len() <= COUNTER_GROUP_DIAGNOSTIC_BYTES);
            assert!(message.capacity() <= COUNTER_GROUP_DIAGNOSTIC_BYTES);
        }
        let error = io::Error::other("界".repeat(COUNTER_GROUP_DIAGNOSTIC_BYTES));
        let message = group_site_failure(program, Path::new("/tmp/界.so"), 7, &error);
        assert!(message.contains("<invalid FD path>+0x7: errno unavailable"));
        assert!(!message.contains('界'));
        assert!(message.len() <= COUNTER_GROUP_DIAGNOSTIC_BYTES);
        assert!(message.capacity() <= COUNTER_GROUP_DIAGNOSTIC_BYTES);
        assert!(!counter_attach_path_is_valid(Path::new("/tmp/界.so")));
        assert!(!counter_attach_path_is_valid(Path::new(
            "/proc/self/fd/12345678901"
        )));
    }
    // These unchanged exhaustion messages also enter Counts' retained
    // failures. Include their actual format capacity, not only text length.
    for (_, message) in [
        unfinished_after_exhaustion(u32::MAX, false),
        unfinished_after_exhaustion(u32::MAX, true),
        exhausted_multi(u32::MAX, usize::MAX, usize::MAX, false),
        exhausted_multi(u32::MAX, usize::MAX, usize::MAX, true),
    ] {
        assert!(message.len() <= COUNTER_GROUP_DIAGNOSTIC_BYTES);
        assert!(message.capacity() <= COUNTER_GROUP_DIAGNOSTIC_BYTES);
    }
    // Detailed keeps the original path and complete error text, including
    // UTF-8 byte growth. The bounded format belongs only to Counts roots.
    let error = io::Error::other("provider 界 failure");
    assert_eq!(
        group_site_failure("p11_return", Path::new("/tmp/界.so"), 0x123, &error),
        "p11_return at /tmp/界.so+0x123: provider 界 failure"
    );
}

// Exercise actual grouping and registered ownership with real file FDs.
// Matching kernel-link qualification remains in the separate native cells.
#[test]
fn counter_bank_multi_groups_use_fixed_roots_and_exact_cookies() {
    let (_fixture, pins, mut first, mut second, _) =
        counter_banks::tests::growth_provider_fixture();
    first.index = 511;
    first.descriptor_index = 17;
    first.file_offset = 0x80;
    second.index = 512;
    second.descriptor_index = 18;
    second.file_offset = 0x90;
    let mut third = first.clone();
    third.index = 513;
    third.descriptor_index = 19;
    third.file_offset = 0xa0;
    let slots = vec![second, third, first];
    let targets: BTreeMap<_, _> = slots
        .iter()
        .map(|slot| {
            (
                slot.index,
                (
                    pins.attach_path_for(slot.object).unwrap(),
                    pins.abi_for(slot.object).unwrap(),
                ),
            )
        })
        .collect();
    let groups: Vec<StaticGroup> = group_static_slots_with_roots(
        &slots,
        CapturePolicy::Counter(CounterMode::Counts),
        false,
        &targets,
        StaticRoots::CounterBanks,
        Some(CounterMode::Counts),
        false,
        false,
    )
    .unwrap();
    assert_eq!(groups.len(), 2);
    assert!(
        groups
            .iter()
            .all(|group| group.entry_program == "p11_counter_bank_entry"
                && group.return_program == "p11_counter_bank_return")
    );
    type RecordedMultiCall = (&'static str, Vec<(u64, u64)>, bool);
    let mut calls: Vec<RecordedMultiCall> = Vec::new();
    let (bundles, outcome) = attach_target_groups_with(
        &groups,
        |_| Some(7),
        |program, _, sites, is_return| {
            calls.push((program, sites.to_vec(), is_return));
            Ok(tempfile::tempfile().unwrap().into())
        },
    )
    .unwrap();
    let _: &Vec<MultiLinkBundle<OwnedFd>> = &bundles;
    assert_eq!(calls.len(), 4);
    for pair in calls.as_chunks::<2>().0 {
        assert_eq!((pair[0].0, pair[0].2), ("p11_counter_bank_return", true));
        assert_eq!((pair[1].0, pair[1].2), ("p11_counter_bank_entry", false));
        assert_eq!(pair[0].1, pair[1].1);
    }
    let mut sites: Vec<_> = calls
        .iter()
        .filter(|call| !call.2)
        .flat_map(|call| call.1.iter().copied())
        .collect();
    sites.sort_unstable_by_key(|site| site.1);
    assert_eq!(
        sites,
        [
            (0x80, 0x0000_0011_0000_01ff),
            (0x90, 0x0000_0012_0000_0200),
            (0xa0, 0x0000_0013_0000_0201),
        ]
    );
    let mut completed: Vec<_> = outcome.completed.iter().map(|(index, _)| *index).collect();
    completed.sort_unstable();
    assert_eq!(
        completed,
        [511, 512, 513],
        "each original slot is acknowledged exactly once"
    );
    assert_eq!(outcome.successful.len(), 6);
    assert!(outcome.failures.is_empty() && !outcome.exhausted);
    let mut links: Vec<RegisteredLink> = Vec::new();
    let mut pairs = pid_continuity::PairBook::default();
    let reserved: Result<(), counter_banks::BankRefusal> =
        reserve_counter_multi_link_capacity(&mut links, 1);
    reserved.unwrap();
    let called = std::cell::Cell::new(false);
    let invalid: io::Result<()> = retain_counter_multi_leaf(
        &mut links,
        &mut pairs,
        "p11_counter_bank_return",
        &[(0x80, 0x0000_0011_0000_01ff)],
        &BTreeMap::new(),
        || {
            called.set(true);
            Ok(tempfile::tempfile().unwrap().into())
        },
    );
    assert!(
        invalid.is_err() && !called.get() && links.is_empty(),
        "unknown cookie refuses before the native leaf"
    );
    for (policy, unsafe_object, bad_abi) in [
        (CapturePolicy::Allowlisted, false, false),
        (CapturePolicy::AggregateOnly, true, false),
        (CapturePolicy::AggregateOnly, false, true),
        (CapturePolicy::AggregateOnly, false, false),
    ] {
        let mut target_facts = targets.clone();
        if bad_abi {
            target_facts.get_mut(&511).unwrap().1 = ElfAbi::Ilp32;
        }
        let refused: Result<Vec<StaticGroup>> = group_static_slots_with_roots(
            &slots,
            policy,
            unsafe_object,
            &target_facts,
            StaticRoots::CounterBanks,
            Some(CounterMode::Counts),
            false,
            false,
        );
        assert!(refused.is_err());
    }
    let detailed = group_static_slots(&slots, CapturePolicy::AggregateOnly, false, &targets);
    assert!(
        detailed
            .iter()
            .all(|group| group.entry_program == "p11_entry")
    );
}

/// The ia32 twin of counter grouping: a Counter policy with bank roots
/// and an ia32 (Ilp32) slot refuses at the LP64 guard — past the earlier
/// policy-mismatch arm — naming the mode. The Lp64 twin is accepted.
/// All three modes reach this guard through the public CLI.
#[test]
fn counter_grouping_refuses_ia32_slots_per_mode_with_lp64_twin() {
    for mode in [
        CounterMode::Counts,
        CounterMode::Timestamps,
        CounterMode::Latency,
    ] {
        let (_fixture, pins, first, _, _) = counter_banks::tests::growth_provider_fixture();
        let slots = vec![first.clone()];
        let targets: BTreeMap<_, _> = slots
            .iter()
            .map(|slot| {
                (
                    slot.index,
                    (
                        pins.attach_path_for(slot.object).unwrap(),
                        pins.abi_for(slot.object).unwrap(),
                    ),
                )
            })
            .collect();
        let accepted = group_static_slots_with_roots(
            &slots,
            CapturePolicy::Counter(mode),
            false,
            &targets,
            StaticRoots::CounterBanks,
            Some(mode),
            false,
            false,
        );
        assert!(accepted.is_ok(), "{mode:?} Lp64 twin groups");
        let mut ia32 = targets.clone();
        ia32.get_mut(&first.index).unwrap().1 = ElfAbi::Ilp32;
        let error = group_static_slots_with_roots(
            &slots,
            CapturePolicy::Counter(mode),
            false,
            &ia32,
            StaticRoots::CounterBanks,
            Some(mode),
            false,
            false,
        )
        .expect_err("ia32 slot must refuse grouping");
        let text = format!("{error:#}");
        assert!(
            text.contains("requires an LP64 retained-FD attach path"),
            "{mode:?}: {text}"
        );
        assert!(
            text.contains(mode.name()),
            "{mode:?}: refusal names the mode: {text}"
        );
        assert!(
            !text.contains("fixed aggregate-only roots"),
            "{mode:?}: past the policy-mismatch arm: {text}"
        );
        // The missing-facts refusal names the mode too.
        let mut missing = targets.clone();
        missing.remove(&first.index);
        let error = group_static_slots_with_roots(
            &slots,
            CapturePolicy::Counter(mode),
            false,
            &missing,
            StaticRoots::CounterBanks,
            Some(mode),
            false,
            false,
        )
        .expect_err("missing facts must refuse grouping");
        let text = format!("{error:#}");
        assert!(
            text.contains("target facts missing before grouping"),
            "{mode:?}: {text}"
        );
        assert!(
            text.contains(mode.name()),
            "{mode:?}: refusal names the mode: {text}"
        );
    }
    // Fallback when neither the policy nor preparation pins a mode.
    let (_fixture, pins, first, _, _) = counter_banks::tests::growth_provider_fixture();
    let slots = vec![first.clone()];
    let mut ia32: BTreeMap<_, _> = slots
        .iter()
        .map(|slot| {
            (
                slot.index,
                (
                    pins.attach_path_for(slot.object).unwrap(),
                    pins.abi_for(slot.object).unwrap(),
                ),
            )
        })
        .collect();
    ia32.get_mut(&first.index).unwrap().1 = ElfAbi::Ilp32;
    let error = group_static_slots_with_roots(
        &slots,
        CapturePolicy::AggregateOnly,
        false,
        &ia32,
        StaticRoots::CounterBanks,
        None,
        false,
        false,
    )
    .expect_err("fallback must refuse grouping");
    let text = format!("{error:#}");
    assert!(
        text.contains("private counter grouping requires an LP64"),
        "fallback names counter: {text}"
    );
}

#[test]
fn counter_bank_multi_append_and_late_failure_preserve_old_groups() {
    for refusal in [None, Some(libc::EOPNOTSUPP), Some(libc::EMFILE)] {
        let (_fixture, pins, first, mut second, _) =
            counter_banks::tests::growth_provider_fixture();
        let old_slots: Vec<_> = (0..511)
            .map(|index| {
                let mut slot = first.clone();
                slot.index = index;
                slot.file_offset = 0x1000 + 16 * u64::from(index);
                slot
            })
            .collect();
        let mut addition = first.clone();
        addition.index = 511;
        addition.file_offset = 0x1000 + 16 * 511;
        second.index = 512;
        second.file_offset = 0x1000;
        let fresh = vec![addition, second];
        let all_targets: BTreeMap<_, _> = old_slots
            .iter()
            .chain(&fresh)
            .map(|slot| {
                (
                    slot.index,
                    (
                        pins.attach_path_for(slot.object).unwrap(),
                        pins.abi_for(slot.object).unwrap(),
                    ),
                )
            })
            .collect();
        let old_groups: Vec<StaticGroup> = group_static_slots_with_roots(
            &old_slots,
            CapturePolicy::Counter(CounterMode::Counts),
            false,
            &all_targets,
            StaticRoots::CounterBanks,
            Some(CounterMode::Counts),
            false,
            false,
        )
        .unwrap();
        let fresh_groups: Vec<StaticGroup> = group_static_slots_with_roots(
            &fresh,
            CapturePolicy::Counter(CounterMode::Counts),
            false,
            &all_targets,
            StaticRoots::CounterBanks,
            Some(CounterMode::Counts),
            false,
            false,
        )
        .unwrap();
        assert_eq!(old_groups.len(), 1);
        assert_eq!(fresh_groups.len(), 2);
        let mut links: Vec<RegisteredLink> = Vec::new();
        let mut pairs = pid_continuity::PairBook::default();
        let reserved: Result<(), counter_banks::BankRefusal> =
            reserve_counter_multi_link_capacity(&mut links, old_slots.len());
        reserved.unwrap();
        let old_index: BTreeMap<_, _> = old_groups
            .iter()
            .flat_map(|group| &group.members)
            .map(|member| (member.cookie, member.slot.index))
            .collect();
        let (_, old_outcome): (Vec<MultiLinkBundle<()>>, AttachOutcome) =
            attach_target_groups_with(
                &old_groups,
                |_| Some(1),
                |program, _, sites, _| {
                    retain_counter_multi_leaf(
                        &mut links,
                        &mut pairs,
                        program,
                        sites,
                        &old_index,
                        || Ok(tempfile::tempfile().unwrap().into()),
                    )
                },
            )
            .unwrap();
        assert_eq!(old_outcome.completed.len(), 511);
        assert_eq!(links.len(), 2);
        let original_fds: Vec<_> = links
            .iter()
            .flat_map(|link| match link {
                RegisteredLink::MultiUProbe { fds, .. } => fds
                    .iter()
                    .map(std::os::fd::AsRawFd::as_raw_fd)
                    .collect::<Vec<_>>(),
                _ => unreachable!(),
            })
            .collect();
        let old_members: Vec<u32> = (0..511).collect();
        assert!(
            links
                .iter()
                .all(|link| link.slots() == old_members.as_slice())
        );
        let reserved: Result<(), counter_banks::BankRefusal> =
            reserve_counter_multi_link_capacity(&mut links, fresh.len());
        reserved.unwrap();
        let fresh_index: BTreeMap<_, _> = fresh_groups
            .iter()
            .flat_map(|group| &group.members)
            .map(|member| (member.cookie, member.slot.index))
            .collect();
        let mut native_calls = 0;
        let outcome: Result<(Vec<MultiLinkBundle<()>>, AttachOutcome), BackendFallbackRequired> =
            attach_target_groups_with(
                &fresh_groups,
                |_| Some(2),
                |program, _, sites, _| {
                    assert!(sites.iter().all(|(_, cookie)| {
                        fresh_index
                            .get(cookie)
                            .is_some_and(|slot| matches!(*slot, 511 | 512))
                    }));
                    retain_counter_multi_leaf(
                        &mut links,
                        &mut pairs,
                        program,
                        sites,
                        &fresh_index,
                        || {
                            native_calls += 1;
                            if native_calls == 3
                                && let Some(errno) = refusal
                            {
                                Err(io::Error::from_raw_os_error(errno))
                            } else {
                                Ok(tempfile::tempfile().unwrap().into())
                            }
                        },
                    )
                },
            );
        match refusal {
            None => {
                let (_, outcome) = outcome.unwrap();
                let completed: BTreeSet<_> = outcome
                    .completed
                    .into_iter()
                    .map(|(index, _)| index)
                    .collect();
                assert_eq!(completed, BTreeSet::from([511, 512]));
                assert!(!outcome.exhausted && outcome.failures.is_empty());
                assert_eq!(links.len(), 6);
            }
            Some(libc::EMFILE) => {
                let (_, outcome) = outcome.unwrap();
                assert!(outcome.exhausted);
                assert_eq!(
                    links.len(),
                    4,
                    "the successful fresh return/entry leaves remain owned"
                );
            }
            Some(_) => {
                assert!(outcome.is_err());
                assert_eq!(
                    links.len(),
                    4,
                    "late Unsupported cannot drop earlier acquired leaves inline"
                );
            }
        }
        assert!(
            original_fds
                .iter()
                .all(|fd| unsafe { libc::fcntl(*fd, libc::F_GETFD) } >= 0)
        );
        assert!(
            links[..2]
                .iter()
                .all(|link| link.slots() == old_members.as_slice())
        );
        let requested = BTreeSet::from([511, 512]);
        let candidate_check: Result<()> = validate_counter_group_retirement(&links, &requested);
        candidate_check.unwrap();
        let selected = extract_selected_links(&mut links, &mut pairs, |link| {
            link.slots().iter().any(|slot| requested.contains(slot))
        });
        let selected = selected
            .into_iter()
            .map(|link| (link.producer(), link))
            .collect();
        let mut closed = Vec::new();
        let failures = detach_selected_with(selected, |link: RegisteredLink| {
            closed.push(link.producer());
            drop(link);
            Ok(())
        });
        assert!(failures.is_empty());
        assert!(closed.windows(2).all(|pair| !matches!(
            pair,
            [
                ProducerProgram::UProbe("p11_counter_bank_return"),
                ProducerProgram::UProbe("p11_counter_bank_entry")
            ]
        )));
        assert_eq!(links.len(), 2);
        assert!(
            links
                .iter()
                .all(|link| link.slots() == old_members.as_slice())
        );
        assert!(
            original_fds
                .iter()
                .all(|fd| unsafe { libc::fcntl(*fd, libc::F_GETFD) } >= 0)
        );
    }
}

#[test]
fn counter_bank_multi_refuses_partial_published_rebuild() {
    let mut pairs = pid_continuity::PairBook::default();
    let mut links: Vec<_> = ["p11_counter_bank_return", "p11_counter_bank_entry"]
        .into_iter()
        .map(|program| RegisteredLink::MultiUProbe {
            program,
            slots: vec![0, 1],
            fds: vec![tempfile::tempfile().unwrap().into()],
            registration: pairs.register(),
        })
        .collect();
    let original_fds: Vec<_> = links
        .iter()
        .flat_map(|link| match link {
            RegisteredLink::MultiUProbe { fds, .. } => fds
                .iter()
                .map(std::os::fd::AsRawFd::as_raw_fd)
                .collect::<Vec<_>>(),
            _ => unreachable!(),
        })
        .collect();
    let partial: Result<()> = validate_counter_group_retirement(&links, &BTreeSet::from([1]));
    assert!(partial.is_err());
    assert_eq!(links.len(), 2);
    assert!(links.iter().all(|link| link.slots() == [0, 1]));
    assert!(
        original_fds
            .iter()
            .all(|fd| unsafe { libc::fcntl(*fd, libc::F_GETFD) } >= 0)
    );
    let whole: Result<()> = validate_counter_group_retirement(&links, &BTreeSet::from([0, 1]));
    whole.unwrap();
    let selected = extract_selected_links(&mut links, &mut pairs, |_| true);
    let mut closed = Vec::new();
    assert!(
        detach_selected_with(
            selected
                .into_iter()
                .map(|link| (link.producer(), link))
                .collect(),
            |link: RegisteredLink| {
                closed.push(link.producer());
                drop(link);
                Ok(())
            }
        )
        .is_empty()
    );
    assert_eq!(
        closed,
        [
            ProducerProgram::UProbe("p11_counter_bank_entry"),
            ProducerProgram::UProbe("p11_counter_bank_return")
        ]
    );
    assert!(links.is_empty());
    let mut links = Vec::new();
    let overflow: Result<(), counter_banks::BankRefusal> =
        reserve_counter_multi_link_capacity(&mut links, usize::MAX);
    assert!(overflow.is_err());
    assert_eq!(
        links.capacity(),
        0,
        "overflow refuses before registry allocation"
    );
}

#[test]
fn selected_multi_late_unsupported_keeps_every_acquired_group_fd() {
    for fail_second_group in [false, true] {
        let (slots, targets) = two_groups();
        let groups = group_static_slots(&slots, CapturePolicy::Allowlisted, false, &targets);
        let mut retained: Vec<OwnedFd> = Vec::new();
        let result = attach_target_groups_with(
            &groups,
            |_| Some(7),
            |_, path, _, is_return| {
                let refuse = if fail_second_group {
                    path == Path::new("/b.so") && is_return
                } else {
                    !is_return
                };
                let acquired = if refuse {
                    Err(io::Error::from_raw_os_error(libc::EOPNOTSUPP))
                } else {
                    Ok(tempfile::tempfile().unwrap().into())
                };
                selected_detailed::multi::retain_success(acquired, |fd| retained.push(fd))
            },
        );
        assert!(
            result.is_err(),
            "real group orchestration must return fallback sentinel"
        );
        assert_eq!(retained.len(), if fail_second_group { 2 } else { 1 });
        assert!(
            retained
                .iter()
                .all(|fd| unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFD) } >= 0),
            "later group failure must leave acquired native fds with their original owner"
        );
        // The preparation failure transfers this same retained Session to
        // actual terminal cleanup; this test grants no joined receipt.
    }
}

#[test]
fn multi_unsupported_aborts_with_the_fallback_sentinel() {
    let (slots, targets) = two_groups();
    let groups = group_static_slots(&slots, CapturePolicy::Allowlisted, false, &targets);
    for errno in [libc::ENOTSUP, libc::EOPNOTSUPP] {
        let mock = MockGroup {
            calls: std::cell::RefCell::new(Vec::new()),
            fail: Box::new(move |_, _, _| Some(io::Error::from_raw_os_error(errno))),
        };
        let error = attach_target_groups_with(&groups, |_| Some(7), mock.leaf()).unwrap_err();
        assert!(
            format!("{error}").contains("multi-uprobe unsupported"),
            "unexpected sentinel text: {error}"
        );
        assert_eq!(mock.calls.borrow().len(), 1);
    }
}

#[test]
fn multi_unsupported_on_entry_side_still_aborts() {
    let (slots, targets) = two_groups();
    let groups = group_static_slots(&slots, CapturePolicy::Allowlisted, false, &targets);
    let mock = MockGroup {
        calls: std::cell::RefCell::new(Vec::new()),
        fail: Box::new(|_, _, is_return| {
            if !is_return {
                Some(io::Error::from_raw_os_error(libc::ENOTSUP))
            } else {
                None
            }
        }),
    };
    let error = attach_target_groups_with(&groups, |_| Some(7), mock.leaf()).unwrap_err();
    assert!(format!("{error}").contains("multi-uprobe unsupported"));
    // Return linked, then the entry side proved the kernel lacks multi.
    assert_eq!(mock.calls.borrow().len(), 2);
}

fn multi_link(program: &'static str, slots: Vec<u32>) -> RegisteredLink {
    RegisteredLink::MultiUProbe {
        program,
        slots,
        fds: Vec::new(),
        registration: None,
    }
}

#[test]
fn multi_link_registry_reports_members_program_and_no_context() {
    let link = multi_link("p11_entry", vec![3, 7]);
    assert_eq!(link.slots(), &[3, 7]);
    assert!(matches!(
        link.producer(),
        ProducerProgram::UProbe("p11_entry")
    ));
    assert_eq!(link.context(), None);
    let link = multi_link("p11_return", vec![9]);
    assert!(matches!(
        link.producer(),
        ProducerProgram::UProbe("p11_return")
    ));
}

#[test]
fn partial_multi_member_detected_whole_bundle_is_not() {
    let links = vec![multi_link("p11_return", vec![3, 7])];
    assert_eq!(
        find_partial_multi_member(&links, &BTreeSet::from([7, 9])),
        Some(7)
    );
    assert_eq!(
        find_partial_multi_member(&links, &BTreeSet::from([3, 7])),
        None
    );
    assert_eq!(
        find_partial_multi_member(&links, &BTreeSet::from([9])),
        None
    );
    assert_eq!(find_partial_multi_member(&[], &BTreeSet::from([7])), None);
}

#[test]
fn slot_coverage_sees_multi_members() {
    let links = vec![multi_link("p11_return", vec![3, 7])];
    assert!(links_cover_slot(&links, 7));
    assert!(!links_cover_slot(&links, 9));
    assert!(!links_cover_slot(&[], 7));
}

#[test]
fn rebuild_closure_collects_every_affected_member() {
    let links = vec![
        multi_link("p11_return", vec![0, 1, 2]),
        multi_link("p11_entry", vec![0, 1, 2]),
        multi_link("p11_return", vec![5, 6]),
        multi_link("p11_entry", vec![5, 6]),
    ];
    assert_eq!(
        plan_group_rebuild(&links, &BTreeSet::from([1])),
        Some(BTreeSet::from([0, 1, 2])),
        "a partially retired group rebuilds every member, survivors included"
    );
    assert_eq!(
        plan_group_rebuild(&links, &BTreeSet::from([0, 1, 2])),
        None,
        "a wholly retired bundle detaches with no rebuild"
    );
    assert_eq!(
        plan_group_rebuild(&links, &BTreeSet::from([9])),
        None,
        "an unlinked slot never triggers a rebuild"
    );
    assert_eq!(
        plan_group_rebuild(&links, &BTreeSet::new()),
        None,
        "an empty retirement never triggers a rebuild"
    );
    assert_eq!(
        plan_group_rebuild(&[], &BTreeSet::from([1])),
        None,
        "no links means no groups to rebuild"
    );
}

#[test]
fn rebuild_closure_follows_entry_subset_bundles() {
    // An entry-refused member left the return bundle wider than the
    // entry bundle; retiring the refused member still rebuilds the
    // entry side that shares its surviving sibling.
    let links = vec![
        multi_link("p11_return", vec![0, 1]),
        multi_link("p11_entry", vec![0]),
    ];
    assert_eq!(
        plan_group_rebuild(&links, &BTreeSet::from([1])),
        Some(BTreeSet::from([0, 1]))
    );
}

#[test]
fn rebuild_closure_is_transitive_over_overlapping_bundles() {
    let links = vec![
        multi_link("p11_return", vec![0, 1]),
        multi_link("p11_return", vec![1, 2]),
    ];
    assert_eq!(
        plan_group_rebuild(&links, &BTreeSet::from([0])),
        Some(BTreeSet::from([0, 1, 2]))
    );
}

#[test]
fn affected_group_count_covers_disturbed_bundles_once() {
    let links = vec![
        multi_link("p11_return", vec![0, 1, 2]),
        multi_link("p11_entry", vec![0, 1]),
        multi_link("p11_return", vec![5, 6]),
        multi_link("p11_entry", vec![5, 6]),
    ];
    assert_eq!(
        affected_group_count(&links, &BTreeSet::from([0, 1, 2])),
        1,
        "both sides of one group count once"
    );
    assert_eq!(
        affected_group_count(&links, &BTreeSet::from([1, 5])),
        2,
        "members from two groups count both"
    );
    assert_eq!(
        affected_group_count(&links, &BTreeSet::from([9])),
        0,
        "unlinked members disturb no group"
    );
}

type DropRecord = std::rc::Rc<std::cell::RefCell<Vec<Vec<String>>>>;

fn rebuild_drops() -> (DropRecord, impl FnMut(Vec<MultiLinkBundle<MockLink>>)) {
    let drops = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    let record = {
        let drops = std::rc::Rc::clone(&drops);
        move |bundles: Vec<MultiLinkBundle<MockLink>>| {
            drops.borrow_mut().push(
                bundles
                    .iter()
                    .map(|bundle| bundle.program.to_string())
                    .collect(),
            );
        }
    };
    (drops, record)
}

#[test]
fn reattach_all_good_returns_before_entries_with_completions() {
    let (slots, targets) = two_groups();
    let groups = group_static_slots(&slots, CapturePolicy::Allowlisted, false, &targets);
    let mock = MockGroup {
        calls: std::cell::RefCell::new(Vec::new()),
        fail: Box::new(|_, _, _| None),
    };
    let (drops, record) = rebuild_drops();
    let (bundles, outcome) =
        reattach_rebuilt_groups_with(&groups, |_| Some(9), mock.leaf(), record);
    assert_eq!(bundles.len(), 4);
    assert_eq!(outcome.successful.len(), 8);
    assert!(outcome.failures.is_empty());
    assert_eq!(outcome.completed.len(), 4);
    assert!(
        outcome.completed.iter().all(|(_, at)| *at == Some(9)),
        "reactivation carries the clock"
    );
    assert!(drops.borrow().is_empty(), "no rollback without a partial");
    assert_eq!(mock.calls.borrow().len(), 4);
}

#[test]
fn reattach_entry_partial_drops_member_and_reattaches_the_rest() {
    let (slots, targets) = two_groups();
    let groups = group_static_slots(&slots, CapturePolicy::Allowlisted, false, &targets);
    let poison = grouped_offset(&groups, 1);
    let mock = MockGroup {
        calls: std::cell::RefCell::new(Vec::new()),
        fail: Box::new(move |_, sites, is_return| {
            if !is_return && sites.iter().any(|(offset, _)| *offset == poison) {
                Some(io::Error::from_raw_os_error(libc::EINVAL))
            } else {
                None
            }
        }),
    };
    let (drops, record) = rebuild_drops();
    let (bundles, outcome) =
        reattach_rebuilt_groups_with(&groups, |_| Some(9), mock.leaf(), record);
    assert_eq!(outcome.failures.len(), 1);
    assert_eq!(outcome.failures[0].0, 1);
    assert!(
        outcome.failures[0]
            .1
            .starts_with("p11_entry at /a.so+0x18: "),
        "unexpected failure: {}",
        outcome.failures[0].1
    );
    let completed: BTreeSet<u32> = outcome.completed.iter().map(|(slot, _)| *slot).collect();
    assert_eq!(completed, BTreeSet::from([0, 2, 3]));
    assert_eq!(
        outcome.successful.len(),
        6,
        "only kept links count as successful"
    );
    // The dirty round's bundles drop entries-first; the clean group is
    // never detached and the failed member leaves no link behind.
    assert_eq!(drops.borrow().len(), 1);
    assert_eq!(
        drops.borrow()[0],
        vec!["p11_entry".to_string(), "p11_return".to_string()],
        "one rollback round, entries before returns"
    );
    assert_eq!(bundles.len(), 4);
    for bundle in &bundles {
        assert!(
            !bundle.slots.contains(&1),
            "slot 1 keeps no rebuilt link: {bundle:?}"
        );
    }
    let group_b: Vec<_> = bundles
        .iter()
        .filter(|bundle| bundle.slots == vec![2, 3])
        .collect();
    assert_eq!(group_b.len(), 2, "group B attaches once and is kept");
    assert!(
        !outcome.successful.contains(&(1, ProbeSide::Return)),
        "the dropped return endpoint is not reported successful"
    );
    let returns = mock
        .calls
        .borrow()
        .iter()
        .filter(|(_, is_return, _)| *is_return)
        .count();
    assert_eq!(
        returns, 3,
        "group A retries its return once, group B attaches once"
    );
}

/// F-45: a member whose return was refused in a dirty round (another
/// member was entry-partial) is not re-rounded, so its refusal is
/// recorded once — not again with every retry of the remainder.
#[test]
fn reattach_records_a_return_refusal_once_beside_an_entry_partial() {
    let (slots, targets) = two_groups();
    let groups = group_static_slots(&slots, CapturePolicy::Allowlisted, false, &targets);
    let return_poison = grouped_offset(&groups, 0);
    let entry_poison = grouped_offset(&groups, 1);
    let mock = MockGroup {
        calls: std::cell::RefCell::new(Vec::new()),
        fail: Box::new(move |_, sites, is_return| {
            let poison = if is_return {
                return_poison
            } else {
                entry_poison
            };
            sites
                .iter()
                .any(|(offset, _)| *offset == poison)
                .then(|| io::Error::from_raw_os_error(libc::EINVAL))
        }),
    };
    let (_drops, record) = rebuild_drops();
    let (bundles, outcome) =
        reattach_rebuilt_groups_with(&groups, |_| Some(9), mock.leaf(), record);
    let failed: Vec<u32> = outcome.failures.iter().map(|(slot, _)| *slot).collect();
    assert_eq!(
        failed,
        vec![0, 1],
        "one failure per refused member: {:?}",
        outcome.failures
    );
    let completed: BTreeSet<u32> = outcome.completed.iter().map(|(slot, _)| *slot).collect();
    assert_eq!(completed, BTreeSet::from([2, 3]));
    for bundle in &bundles {
        assert!(
            !bundle.slots.contains(&0) && !bundle.slots.contains(&1),
            "no refused member keeps a link: {bundle:?}"
        );
    }
}

#[test]
fn reattach_return_poison_fails_member_without_entry_attempt() {
    let (slots, targets) = two_groups();
    let groups = group_static_slots(&slots, CapturePolicy::Allowlisted, false, &targets);
    let poison = grouped_offset(&groups, 3);
    let mock = MockGroup {
        calls: std::cell::RefCell::new(Vec::new()),
        fail: Box::new(move |_, sites, is_return| {
            if is_return && sites.iter().any(|(offset, _)| *offset == poison) {
                Some(io::Error::from_raw_os_error(libc::EINVAL))
            } else {
                None
            }
        }),
    };
    let (drops, record) = rebuild_drops();
    let (bundles, outcome) =
        reattach_rebuilt_groups_with(&groups, |_| Some(9), mock.leaf(), record);
    assert_eq!(outcome.failures.len(), 1);
    assert_eq!(outcome.failures[0].0, 3);
    assert!(
        outcome.failures[0]
            .1
            .starts_with("p11_return at /b.so+0x28: "),
        "unexpected failure: {}",
        outcome.failures[0].1
    );
    let completed: BTreeSet<u32> = outcome.completed.iter().map(|(slot, _)| *slot).collect();
    assert_eq!(completed, BTreeSet::from([0, 1, 2]));
    assert!(
        drops.borrow().is_empty(),
        "a return refusal leaves no partial link to roll back"
    );
    assert!(
        bundles
            .iter()
            .any(|b| b.program == "p11_return" && b.slots == vec![2]),
        "group B return narrows to its survivor: {bundles:?}"
    );
}

#[test]
fn reattach_persistent_entry_poison_terminates_with_no_links() {
    let (slots, targets) = two_groups();
    let groups = group_static_slots(&slots, CapturePolicy::Allowlisted, false, &targets);
    let mock = MockGroup {
        calls: std::cell::RefCell::new(Vec::new()),
        fail: Box::new(|_, _, is_return| {
            if !is_return {
                Some(io::Error::from_raw_os_error(libc::EINVAL))
            } else {
                None
            }
        }),
    };
    let (drops, record) = rebuild_drops();
    let (bundles, outcome) =
        reattach_rebuilt_groups_with(&groups, |_| Some(9), mock.leaf(), record);
    assert_eq!(outcome.failures.len(), 4);
    assert!(outcome.completed.is_empty());
    assert!(outcome.successful.is_empty());
    assert!(bundles.is_empty(), "no member keeps a partial link");
    assert_eq!(drops.borrow().len(), 2, "one rollback round per group");
    let returns = mock
        .calls
        .borrow()
        .iter()
        .filter(|(_, is_return, _)| *is_return)
        .count();
    assert_eq!(
        returns, 2,
        "a fully poisoned group never retries its return"
    );
}

#[test]
fn reattach_exhaustion_stops_with_explicit_remainder() {
    let (slots, targets) = two_groups();
    let groups = group_static_slots(&slots, CapturePolicy::Allowlisted, false, &targets);
    let mock = MockGroup {
        calls: std::cell::RefCell::new(Vec::new()),
        fail: Box::new(|_, _, is_return| {
            if !is_return {
                Some(io::Error::from_raw_os_error(libc::EMFILE))
            } else {
                None
            }
        }),
    };
    let (drops, record) = rebuild_drops();
    let (bundles, outcome) =
        reattach_rebuilt_groups_with(&groups, |_| Some(9), mock.leaf(), record);
    assert_eq!(outcome.failures.len(), 4);
    assert_eq!(outcome.failures[0].0, 0);
    assert!(
        outcome.failures[0].1.contains("fd table exhausted"),
        "first failure keeps the shared summary: {}",
        outcome.failures[0].1
    );
    for (slot, reason) in outcome.failures.iter().skip(1) {
        assert!(
            reason.contains("was not reattached"),
            "slot {slot} is explicitly unattempted, never silent: {reason}"
        );
    }
    assert!(outcome.completed.is_empty());
    assert!(bundles.is_empty(), "the exhausted round keeps no links");
    assert_eq!(drops.borrow().len(), 1);
    assert!(
        mock.calls
            .borrow()
            .iter()
            .all(|(_, _, sites)| sites.iter().all(|(offset, _)| *offset < 0x20)),
        "group B is never attempted after exhaustion"
    );
}

#[test]
fn reattach_unsupported_aborts_every_remaining_member() {
    let (slots, targets) = two_groups();
    let groups = group_static_slots(&slots, CapturePolicy::Allowlisted, false, &targets);
    let mock = MockGroup {
        calls: std::cell::RefCell::new(Vec::new()),
        fail: Box::new(|_, _, _| Some(io::Error::from_raw_os_error(libc::ENOTSUP))),
    };
    let (drops, record) = rebuild_drops();
    let (bundles, outcome) =
        reattach_rebuilt_groups_with(&groups, |_| Some(9), mock.leaf(), record);
    assert_eq!(outcome.failures.len(), 4);
    for (slot, reason) in &outcome.failures {
        assert!(
            reason.contains("multi-uprobe unsupported"),
            "slot {slot} names the abort: {reason}"
        );
    }
    assert!(outcome.completed.is_empty());
    assert!(bundles.is_empty());
    assert!(drops.borrow().is_empty());
    assert_eq!(mock.calls.borrow().len(), 1);
}

fn retained_target(index: u32, path: &str) -> RetainedStaticTarget {
    let slot = group_slot(index, 1, SlotSemantics::COUNT_ONLY);
    let targets = group_targets(&[(index, path, ElfAbi::Lp64)]);
    let (path, abi) = targets.get(&index).cloned().unwrap();
    RetainedStaticTarget {
        slot,
        path,
        abi,
        held: None,
    }
}

/// The strided static-side walk the cadence receipt proof resumes
/// agrees with the whole-set membership test for every slot and
/// every stride size, including strides that split a multi link's
/// member list and walks that end early.
#[test]
fn static_sides_stride_agrees_with_the_side_set() {
    use crate::semantic_capture::{SidesStep, SidesWalk};
    let multi = |program: &'static str, slots: Vec<u32>| RegisteredLink::MultiUProbe {
        program,
        slots,
        fds: vec![File::open("/dev/null").unwrap().into()],
        registration: None,
    };
    let links = vec![
        multi("p11_entry", (0..100).collect()),
        multi("p11_return", (0..100).filter(|slot| *slot != 57).collect()),
        RegisteredLink::UProbe {
            program: "p11_entry",
            slot: 200,
            id: dummy_uprobe_link_id(),
            registration: None,
        },
        RegisteredLink::UProbe {
            program: "p11_return",
            slot: 200,
            id: dummy_uprobe_link_id(),
            registration: None,
        },
        RegisteredLink::UProbe {
            program: "p11_entry",
            slot: 201,
            id: dummy_uprobe_link_id(),
            registration: None,
        },
    ];
    let sides = current_static_sides_from(&links);
    for slot in (0..110).chain([200, 201, 202]) {
        let expected =
            sides.contains(&(slot, ProbeSide::Entry)) && sides.contains(&(slot, ProbeSide::Return));
        for stride in [1, 7, 64, usize::MAX] {
            let mut walk = SidesWalk::default();
            let mut strides = 0;
            let verdict = loop {
                strides += 1;
                assert!(strides < 1_000, "the walk always advances");
                match static_sides_stride_from(&links, slot, &mut walk, stride) {
                    SidesStep::More => continue,
                    verdict => break verdict,
                }
            };
            assert_eq!(
                verdict == SidesStep::Found,
                expected,
                "slot {slot} stride {stride}"
            );
        }
    }
    // Total units across all strides stay within one visit of each
    // link plus each member compared.
    let members: usize = links.iter().map(|link| link.slots().len()).sum();
    let mut walk = SidesWalk::default();
    let mut strides = 0;
    while static_sides_stride_from(&links, 202, &mut walk, 64) == SidesStep::More {
        strides += 1;
    }
    assert!(strides < (links.len() + members).div_ceil(64));
    for link in links {
        std::mem::forget(link);
    }
}

#[test]
fn pid_continuity_attach_start_precedes_first_return_and_completion() {
    use pid_continuity::{AttachBaseline, NativeAttempt, PairBook};
    let (_dir, pins, target) = pid_continuity::tests::fixture();
    let mut sibling = target.clone();
    sibling.slot.index = 1;
    sibling.slot.file_offset += 8;
    let slots = [target.slot.clone(), sibling.slot.clone()];
    let retained = BTreeMap::from([(0, target), (1, sibling)]);
    let mut pairs = PairBook::default();
    let mut links = Vec::new();
    let times = std::cell::RefCell::new(std::collections::VecDeque::from([10, 20, 40, 50]));
    let calls = std::cell::RefCell::new(Vec::new());
    let outcome = attach_targets_observed_with(&slots, CapturePolicy::AggregateOnly, false,
            |_| Ok(ElfAbi::Lp64),
            |program, slot, point| NativeAttempt::run(|| times.borrow_mut().pop_front(), || {
                assert!(matches!(point.location, UProbeAttachLocation::AbsoluteOffset(offset) if offset == slot.file_offset));
                calls.borrow_mut().push((program, slot.index));
                links.push(RegisteredLink::MultiUProbe {
                    program, slots: vec![slot.index],
                    fds: vec![File::open("/dev/null")?.into()], registration: pairs.register(),
                });
                Ok(())
            }), |_| Some(55)).unwrap();
    assert_eq!(
        *calls.borrow(),
        [
            ("p11_return", 0),
            ("p11_return", 1),
            ("p11_entry", 0),
            ("p11_entry", 1)
        ]
    );
    let completions = std::cell::Cell::new(60);
    pairs.seal(
        &outcome.continuity_rounds,
        Some(AttachBaseline { loss: 7, fault: 0 }),
        Some(0),
        &links,
        &current_static_sides_from(&links),
        &retained,
        || {
            let now = completions.get();
            completions.set(now + 10);
            Some(now)
        },
    );
    let first = pairs
        .stamp_for(
            &slots[0],
            &pins,
            &links,
            &current_static_sides_from(&links),
            &retained,
        )
        .unwrap();
    assert_eq!((first.started_ns, first.completed_ns), (10, 60));
    assert!(
        first.started_ns < 30 && first.completed_ns > 30,
        "EXEC between return and entry cannot look like a completed earlier generation"
    );
    let second = pairs
        .stamp_for(
            &slots[1],
            &pins,
            &links,
            &current_static_sides_from(&links),
            &retained,
        )
        .unwrap();
    assert_eq!((second.started_ns, second.completed_ns), (20, 70));
    assert_eq!(
        outcome.completed,
        [(0, Some(55)), (1, Some(55))],
        "private stamps do not replace existing public completion samples"
    );
}

#[test]
fn pid_continuity_multi_invalidates_connected_survivors_before_detach() {
    use pid_continuity::{AttachBaseline, AttachRound, PairBook};
    let (_dir, pins, target) = pid_continuity::tests::fixture();
    let targets: Vec<_> = (0..4)
        .map(|index| {
            let mut target = target.clone();
            target.slot.index = index;
            target.slot.file_offset += u64::from(index) * 8;
            target
        })
        .collect();
    let mut pairs = PairBook::default();
    let mut links = Vec::new();
    let mut retained = BTreeMap::new();
    let bundles = [
        ("p11_return", vec![0, 1]),
        ("p11_entry", vec![0]),
        ("p11_entry", vec![1, 2]),
        ("p11_return", vec![2]),
        ("p11_return", vec![3]),
        ("p11_entry", vec![3]),
    ]
    .into_iter()
    .map(|(program, slots)| MultiLinkBundle {
        program,
        slots,
        links: vec![File::open("/dev/null").unwrap().into()],
    })
    .collect();
    publish_kept_multi_bundles(&mut links, &mut retained, bundles, &targets, &mut pairs);
    pairs.seal(
        &[
            AttachRound {
                slots: vec![0, 1, 2],
                started_ns: Some(10),
                last_call_ns: Some(20),
            },
            AttachRound {
                slots: vec![3],
                started_ns: Some(10),
                last_call_ns: Some(20),
            },
        ],
        Some(AttachBaseline { loss: 0, fault: 0 }),
        Some(0),
        &links,
        &current_static_sides_from(&links),
        &retained,
        || Some(30),
    );
    let requested = BTreeSet::from([0]);
    let affected = plan_group_rebuild(&links, &requested).unwrap();
    assert_eq!(affected, BTreeSet::from([0, 1, 2]));
    pairs.invalidate(&affected);
    let detached = extract_selected_links(&mut links, &mut pairs, |link| {
        link.slots().iter().any(|slot| affected.contains(slot))
    });
    let failures = detach_selected_with(
        detached
            .into_iter()
            .map(|link| (link.producer(), link))
            .collect(),
        |link| {
            for target in targets.iter().take(3) {
                assert!(pairs.recorded_generation(target.slot.index).is_none());
                assert!(
                    pairs
                        .stamp_for(
                            &target.slot,
                            &pins,
                            &links,
                            &current_static_sides_from(&links),
                            &retained
                        )
                        .is_none(),
                    "all transitive survivors are invalid before the first native detach"
                );
            }
            assert!(
                pairs
                    .stamp_for(
                        &targets[3].slot,
                        &pins,
                        &links,
                        &current_static_sides_from(&links),
                        &retained
                    )
                    .is_some()
            );
            drop(link);
            Err(io::Error::other("scripted native detach failure").into())
        },
    );
    assert_eq!(failures.len(), 4);
    assert!(
        attachment_admission(
            &failures.iter().map(ToString::to_string).collect::<Vec<_>>(),
            true
        )
        .is_err()
    );
}

#[test]
fn pid_continuity_replace_partial_cleanup_and_fallback_invalidate() {
    use pid_continuity::{AttachBaseline, AttachRound, NativeAttempt, PairBook};
    let (_dir, pins, target) = pid_continuity::tests::fixture();
    let mut sibling = target.clone();
    sibling.slot.index = 1;
    sibling.slot.file_offset += 8;
    let targets = [target.clone(), sibling.clone()];
    let slot = target.slot.clone();
    let mut pairs = PairBook::default();
    let mut links = pid_continuity::tests::pair(&mut pairs);
    let mut retained = BTreeMap::from([(0, target.clone())]);
    pairs.seal(
        &[AttachRound {
            slots: vec![0],
            started_ns: Some(10),
            last_call_ns: Some(20),
        }],
        Some(AttachBaseline { loss: 5, fault: 0 }),
        Some(0),
        &links,
        &current_static_sides_from(&links),
        &retained,
        || Some(30),
    );
    let old_generation = pairs.recorded_generation(0).unwrap();
    drop(extract_selected_links(&mut links, &mut pairs, |_| true));
    assert!(pairs.recorded_generation(0).is_none());
    prune_linkless_retained(&mut retained, &links);
    let attach_targets = targets
        .iter()
        .map(|target| (target.slot.index, (target.path.clone(), target.abi)))
        .collect();
    let groups = group_static_slots(
        &[slot.clone(), sibling.slot.clone()],
        CapturePolicy::AggregateOnly,
        false,
        &attach_targets,
    );
    let (bundles, outcome) = attach_target_groups_observed_with(
        &groups,
        |_| Some(55),
        |_, _, sites, is_return| {
            NativeAttempt::run(
                || Some(40),
                || {
                    if !is_return
                        && sites
                            .iter()
                            .any(|(offset, _)| *offset == sibling.slot.file_offset)
                    {
                        return Err(io::Error::from_raw_os_error(libc::EINVAL));
                    }
                    Ok(File::open("/dev/null")?.into())
                },
            )
        },
    )
    .unwrap();
    publish_kept_multi_bundles(&mut links, &mut retained, bundles, &targets, &mut pairs);
    pairs.seal(
        &outcome.continuity_rounds,
        Some(AttachBaseline { loss: 5, fault: 1 }),
        Some(1),
        &links,
        &current_static_sides_from(&links),
        &retained,
        || Some(60),
    );
    assert!(pairs.recorded_generation(0).unwrap() > old_generation);
    assert!(
        pairs.recorded_generation(1).is_none(),
        "the failed replacement entry has no pair authority"
    );
    let affected = plan_group_rebuild(&links, &BTreeSet::from([1])).unwrap();
    assert_eq!(
        affected,
        BTreeSet::from([0, 1]),
        "partial replacement cleanup includes its successful sibling"
    );
    let survivor = retained[&0].clone();
    pairs.invalidate(&affected);
    drop(extract_selected_links(&mut links, &mut pairs, |link| {
        link.slots().iter().any(|slot| affected.contains(slot))
    }));
    assert!(pairs.recorded_generation(0).is_none());
    prune_linkless_retained(&mut retained, &links);
    let targets = BTreeMap::from([(0, (survivor.path.clone(), survivor.abi))]);
    let groups = group_static_slots(
        std::slice::from_ref(&slot),
        CapturePolicy::AggregateOnly,
        false,
        &targets,
    );
    let (bundles, outcome) = reattach_rebuilt_groups_observed_with(
        &groups,
        |_| Some(75),
        |_, _, _, _| NativeAttempt::run(|| Some(70), || Ok(File::open("/dev/null")?.into())),
        drop,
    );
    publish_kept_multi_bundles(&mut links, &mut retained, bundles, &[survivor], &mut pairs);
    pairs.seal(
        &outcome.continuity_rounds,
        Some(AttachBaseline { loss: 5, fault: 1 }),
        Some(1),
        &links,
        &current_static_sides_from(&links),
        &retained,
        || Some(80),
    );
    assert!(
        pairs
            .stamp_for(
                &slot,
                &pins,
                &links,
                &current_static_sides_from(&links),
                &retained
            )
            .unwrap()
            .generation
            > old_generation
    );
    let domain = events::DiscoveryDomain::test_standin(801);
    let tap = PidLifecycleTap::test_for(7, domain.clone());
    tap.begin_read(Some(90));
    tap.observe_empty(Some(90), 0, 0);
    invalidate_pid_session(&mut pairs, Some(&tap)); // shared by producer detach and Drop, even with no links
    assert_eq!(tap.facts(), Err(PidContinuityRefusal::Terminal));
    assert!(pairs.recorded_generation(0).is_none());
    drop(extract_selected_links(&mut links, &mut pairs, |_| true));
    let fallback_domain = events::DiscoveryDomain::test_standin(801);
    assert!(!domain.same_allocation(&fallback_domain));
    let fallback_tap = PidLifecycleTap::test_for(7, fallback_domain.clone());
    assert!(!tap.matches_domain(&fallback_domain));
    assert_eq!(
        fallback_tap.facts().unwrap(),
        pid_continuity::LifecycleFacts::default()
    );
    let fallback = PairBook::default();
    assert!(
        fallback
            .stamp_for(
                &slot,
                &pins,
                &links,
                &current_static_sides_from(&links),
                &retained
            )
            .is_none()
    );
}

#[test]
fn pid_continuity_multi_publishes_only_final_kept_round_and_targets() {
    use pid_continuity::{AttachBaseline, NativeAttempt, PairBook};
    let (_dir, pins, target) = pid_continuity::tests::fixture();
    let (_later_dir, _later_pins, mut later) = pid_continuity::tests::fixture();
    later.slot.index = 3;
    let survivors: Vec<_> = (0..3)
        .map(|index| {
            let mut target = target.clone();
            target.slot.index = index;
            target.slot.file_offset += u64::from(index) * 8;
            target
        })
        .chain([later.clone()])
        .collect();
    let slots: Vec<_> = survivors.iter().map(|target| target.slot.clone()).collect();
    let targets = survivors
        .iter()
        .map(|target| (target.slot.index, (target.path.clone(), target.abi)))
        .collect();
    let mut groups = group_static_slots(&slots, CapturePolicy::AggregateOnly, false, &targets);
    groups.sort_by_key(|group| group.members[0].slot.index);
    let poison = slots[1].file_offset;
    for error in [libc::EMFILE, libc::ENOTSUP] {
        let times = std::cell::Cell::new(100);
        let (bundles, outcome) = reattach_rebuilt_groups_observed_with(
            &groups,
            |_| Some(190),
            |_, path, sites, is_return| {
                NativeAttempt::run(
                    || {
                        let now = times.get();
                        times.set(now + 1);
                        Some(now)
                    },
                    || {
                        if path == later.path {
                            return Err(io::Error::from_raw_os_error(error));
                        }
                        if !is_return && sites.iter().any(|(offset, _)| *offset == poison) {
                            return Err(io::Error::from_raw_os_error(libc::EINVAL));
                        }
                        Ok(File::open("/dev/null")?.into())
                    },
                )
            },
            drop,
        );
        assert_eq!(outcome.exhausted, error == libc::EMFILE);
        assert_eq!(outcome.completed, [(0, Some(190)), (2, Some(190))]);
        assert_eq!(outcome.continuity_rounds.len(), 1);
        let round = &outcome.continuity_rounds[0];
        assert_eq!(round.slots, [0, 2]);
        assert_eq!(
            (round.started_ns, round.last_call_ns),
            (Some(106), Some(107)),
            "the discarded wide round cannot lend its timing to final kept links"
        );
        let mut pairs = PairBook::default();
        let mut links = Vec::new();
        let mut retained = BTreeMap::new();
        publish_kept_multi_bundles(&mut links, &mut retained, bundles, &survivors, &mut pairs);
        assert_eq!(
            retained.keys().copied().collect::<Vec<_>>(),
            [0, 2],
            "the actual kept survivor registry publication must restore its exact target"
        );
        pairs.seal(
            &outcome.continuity_rounds,
            Some(AttachBaseline { loss: 7, fault: 0 }),
            Some(0),
            &links,
            &current_static_sides_from(&links),
            &retained,
            || Some(200),
        );
        let first = pairs
            .stamp_for(
                &slots[0],
                &pins,
                &links,
                &current_static_sides_from(&links),
                &retained,
            )
            .unwrap();
        let generation = first.generation;
        assert_eq!((first.started_ns, first.completed_ns), (106, 200));
        assert_eq!(
            pairs
                .stamp_for(
                    &slots[2],
                    &pins,
                    &links,
                    &current_static_sides_from(&links),
                    &retained
                )
                .unwrap()
                .generation,
            generation
        );
        let second_survivor = retained[&2].clone();
        let affected = plan_group_rebuild(&links, &BTreeSet::from([0])).unwrap();
        assert_eq!(affected, BTreeSet::from([0, 2]));
        pairs.invalidate(&affected);
        drop(extract_selected_links(&mut links, &mut pairs, |link| {
            link.slots().iter().any(|slot| affected.contains(slot))
        }));
        prune_linkless_retained(&mut retained, &links);
        assert!(retained.is_empty());
        let targets = BTreeMap::from([(2, (second_survivor.path.clone(), second_survivor.abi))]);
        let rebuilt = group_static_slots(
            std::slice::from_ref(&second_survivor.slot),
            CapturePolicy::AggregateOnly,
            false,
            &targets,
        );
        let (bundles, outcome) = reattach_rebuilt_groups_observed_with(
            &rebuilt,
            |_| Some(209),
            |_, _, _, _| {
                NativeAttempt::run(
                    || {
                        let now = times.get();
                        times.set(now + 1);
                        Some(now)
                    },
                    || Ok(File::open("/dev/null")?.into()),
                )
            },
            drop,
        );
        publish_kept_multi_bundles(
            &mut links,
            &mut retained,
            bundles,
            &[second_survivor],
            &mut pairs,
        );
        pairs.seal(
            &outcome.continuity_rounds,
            Some(AttachBaseline { loss: 7, fault: 0 }),
            Some(0),
            &links,
            &current_static_sides_from(&links),
            &retained,
            || Some(210),
        );
        assert!(
            pairs
                .stamp_for(
                    &slots[2],
                    &pins,
                    &links,
                    &current_static_sides_from(&links),
                    &retained
                )
                .unwrap()
                .generation
                > generation,
            "restored held facts remain usable for the next survivor rebuild"
        );
        assert!(!retained.contains_key(&0));
    }
}

#[test]
fn retention_keeps_exact_facts_for_linked_slots_only() {
    let slots = vec![
        group_slot(0, 1, SlotSemantics::COUNT_ONLY),
        group_slot(1, 1, SlotSemantics::COUNT_ONLY),
        group_slot(2, 1, SlotSemantics::COUNT_ONLY),
    ];
    let targets = group_targets(&[
        (0, "/a.so", ElfAbi::Lp64),
        (1, "/a.so", ElfAbi::Lp64),
        (2, "/a.so", ElfAbi::Lp64),
    ]);
    let successful = BTreeSet::from([(0, ProbeSide::Return), (0, ProbeSide::Entry)]);
    let mut retained = BTreeMap::new();
    retain_from_successful(&mut retained, &slots, &targets, &successful);
    assert_eq!(retained.keys().copied().collect::<Vec<_>>(), vec![0]);
    let kept = retained.get(&0).unwrap();
    assert_eq!(kept.slot, slots[0]);
    assert_eq!(kept.path, PathBuf::from("/a.so"));
    assert_eq!(kept.abi, ElfAbi::Lp64);
}

#[test]
fn retention_overwrites_stale_descriptors_on_reattach() {
    let slots = vec![group_slot(0, 1, SlotSemantics::COUNT_ONLY)];
    let targets = group_targets(&[(0, "/a.so", ElfAbi::Lp64)]);
    let mut retained = BTreeMap::from([(0, retained_target(0, "/a.so"))]);
    retained.get_mut(&0).unwrap().slot.descriptor_index = 5;
    let successful = BTreeSet::from([(0, ProbeSide::Return), (0, ProbeSide::Entry)]);
    retain_from_successful(&mut retained, &slots, &targets, &successful);
    assert_eq!(
        retained.get(&0).unwrap().slot.descriptor_index,
        slots[0].descriptor_index,
        "reattach replaces the frozen descriptor it superseded"
    );
}

#[test]
fn prune_drops_facts_for_linkless_slots() {
    let mut retained = BTreeMap::from([
        (0, retained_target(0, "/a.so")),
        (1, retained_target(1, "/a.so")),
        (2, retained_target(2, "/a.so")),
    ]);
    let links = vec![multi_link("p11_return", vec![0, 1])];
    prune_linkless_retained(&mut retained, &links);
    assert_eq!(
        retained.keys().copied().collect::<Vec<_>>(),
        vec![0, 1],
        "facts survive exactly while a link does"
    );
}

#[test]
fn template_semantics_route_to_their_template_group() {
    let template = SlotSemantics {
        template0_arg: 1,
        ..SlotSemantics::COUNT_ONLY
    };
    let slots = vec![
        group_slot(0, 1, SlotSemantics::COUNT_ONLY),
        group_slot(1, 1, template),
    ];
    let targets = group_targets(&[(0, "/a.so", ElfAbi::Lp64), (1, "/a.so", ElfAbi::Lp64)]);
    let groups = group_static_slots(
        &slots,
        CapturePolicy::UnsafeUnvalidatedMetadata,
        false,
        &targets,
    );
    assert_eq!(groups.len(), 2);
    assert_eq!(groups[0].entry_program, "p11_entry");
    assert_eq!(group_member_indices(&groups[0]), vec![0]);
    assert_eq!(groups[1].entry_program, "p11_entry_template");
    assert_eq!(group_member_indices(&groups[1]), vec![1]);
}

#[test]
fn journal_grouping_resolves_the_journal_pair() {
    // Journal sessions group over the swapped pair: one journal entry
    // link plus one journal return link per (path, entry program) group.
    // The journal build carries no unsafe/ia32 entry variants, so template
    // semantics, an unsafe policy and an Ilp32 ABI all still resolve the
    // single journal entry program; members, offsets and cookies are the
    // ordinary grouping facts.
    let template = SlotSemantics {
        template1_arg: 1,
        ..SlotSemantics::COUNT_ONLY
    };
    let slots = vec![
        group_slot(0, 1, SlotSemantics::COUNT_ONLY),
        group_slot(1, 1, template),
        group_slot(2, 2, SlotSemantics::COUNT_ONLY),
    ];
    let targets = group_targets(&[
        (0, "/a.so", ElfAbi::Lp64),
        (1, "/a.so", ElfAbi::Ilp32),
        (2, "/b.so", ElfAbi::Lp64),
    ]);
    for policy in [
        CapturePolicy::Allowlisted,
        CapturePolicy::UnsafeUnvalidatedMetadata,
    ] {
        let groups = group_static_slots_with_roots(
            &slots,
            policy,
            false,
            &targets,
            StaticRoots::Detailed,
            None,
            true,
            false,
        )
        .unwrap();
        assert_eq!(groups.len(), 2, "{policy:?}: one group per path");
        for group in &groups {
            assert_eq!(group.entry_program, "p11_entry_journal", "{policy:?}");
            assert_eq!(group.return_program, "p11_return_journal", "{policy:?}");
        }
        assert_eq!(group_member_indices(&groups[0]), vec![0, 1]);
        assert_eq!(group_member_indices(&groups[1]), vec![2]);
        assert_eq!(groups[0].path, PathBuf::from("/a.so"));
        assert_eq!(groups[1].path, PathBuf::from("/b.so"));
        for member in groups.iter().flat_map(|group| &group.members) {
            assert_eq!(
                member.cookie,
                attach_cookie(member.slot.index, member.slot.descriptor_index),
                "slot {}",
                member.slot.index
            );
        }
        assert_ne!(grouped_offset(&groups, 0), grouped_offset(&groups, 1));
    }
}

#[test]
fn only_static_slot_programs_have_endpoint_identities() {
    assert_eq!(
        static_endpoint("p11_return", 7),
        Some((7, ProbeSide::Return))
    );
    for program in [
        "p11_entry",
        "p11_entry_ia32",
        "p11_entry_template",
        "p11_entry_template_types",
        "p11_entry_template_pair",
    ] {
        assert_eq!(static_endpoint(program, 7), Some((7, ProbeSide::Entry)));
    }
    for program in [
        "dl_debug_state",
        "function_list_entry",
        "function_list_return",
        "interface_list_entry",
        "interface_list_return",
        "interface_entry",
        "interface_return",
        "task_newtask",
        "sched_process_exec",
        "sched_process_exit",
    ] {
        assert_eq!(static_endpoint(program, 7), None, "{program}");
    }
}

#[test]
fn mandatory_lifecycle_refuses_hook_loss() {
    let mut state = ();
    let outcome = attach_lifecycle_with::<_, ()>(
        &mut state,
        |_, program| {
            assert_eq!(program, "sched_process_exec");
            Err(aya::programs::ProgramError::IOError(io::Error::other("tracefs not found")).into())
        },
        |_, _, _| Ok(()),
    );
    assert!(outcome.is_err());
}

#[test]
fn process_creation_infrastructure_is_mandatory_in_every_scope() {
    let cgroup = Scope::Cgroup {
        id: 1,
        path: "/".into(),
        dir: Arc::new(File::open("/").unwrap()),
    };
    for (scope, policy, expected) in [
        (Scope::Pid(7), CapturePolicy::Allowlisted, true),
        (
            Scope::Pid(7),
            CapturePolicy::UnsafeUnvalidatedMetadata,
            true,
        ),
        (Scope::Pid(7), CapturePolicy::AggregateOnly, true),
        (cgroup, CapturePolicy::Allowlisted, true),
    ] {
        assert_eq!(process_creation_capture_enabled(&scope, policy), expected);
    }
}

#[test]
fn dynamic_export_snapshot_is_exact_and_deduplicates_the_link_pair() {
    let context = LoaderContextId::from_case_id(0);
    let other = LoaderContextId::from_case_id(1);
    let exact = DynamicExportIdentity {
        object: PinnedObjectId(7),
        file_offset: 0x10,
        cookie: 3,
        abi: HookAbi::FunctionList,
    };
    let different = DynamicExportIdentity {
        file_offset: 0x20,
        ..exact
    };
    let links = [
        (context, Some(exact)),
        (context, Some(exact)),
        (context, Some(different)),
        (other, Some(exact)),
        (context, None),
    ];

    let snapshot = dynamic_export_snapshot_with(&links, context, |link| *link);

    assert_eq!(snapshot, [exact, different]);
}

#[test]
fn discovery_counter_snapshots_are_absolute_and_regressions_fail_closed() {
    let cells: [&[u64]; 5] = [&[1, 2], &[3, 4], &[5, 6], &[7, 8], &[9, 10]];
    let first = counter_snapshot_with(
        |index| {
            Ok(cells[index as usize]
                .iter()
                .copied()
                .fold(0u64, u64::saturating_add))
        },
        2,
    )
    .unwrap();
    assert_eq!(first.ring_loss, 3);
    assert_eq!(first.export_state_failures, 7);
    assert_eq!(first.export_bounded_read_failures, 11);
    assert_eq!(first.loader_hits, 15);
    assert_eq!(first.loader_state_read_failures, 19);
    assert_eq!(first.abi_refusals, 2);

    let mut retained = CounterSnapshot::default();
    assert!(retained.replace_with(first));
    assert_eq!(retained, first);
    let cells: [&[u64]; 5] = [&[2, 2], &[4, 4], &[6, 6], &[8, 8], &[10, 10]];
    let next = counter_snapshot_with(
        |index| {
            Ok(cells[index as usize]
                .iter()
                .copied()
                .fold(0u64, u64::saturating_add))
        },
        3,
    )
    .unwrap();
    assert!(retained.replace_with(next));
    assert_eq!(retained.abi_refusals, 3);
    assert_eq!(
        retained.loader_hits, 16,
        "absolute values are replaced, not added"
    );

    let decreased = CounterSnapshot {
        ring_loss: next.ring_loss - 1,
        ..next
    };
    assert!(!retained.replace_with(decreased));
    assert!(!retained.replace_with(CounterSnapshot {
        abi_refusals: next.abi_refusals - 1,
        ..next
    }));
    assert_eq!(
        retained, next,
        "a regressing cell retains the prior authority"
    );
}

/// The produced snapshot carries each ring's submitted total — the
/// kernel half of the cross-check — from its own map cells, and a
/// regressing produced total fails closed like every other cell.
/// (The RED twin first placed these cells in `CounterSnapshot`; the
/// privileged all-zero-healthy checks proved that map must stay
/// failure-only, so the counters moved to their own map.)
#[test]
fn produced_snapshot_carries_each_rings_submit_total() {
    let cells: [&[u64]; 2] = [&[40, 2], &[7]];
    let snapshot = produced_snapshot_with(|index| {
        Ok(cells[index as usize]
            .iter()
            .copied()
            .fold(0u64, u64::saturating_add))
    })
    .unwrap();
    assert_eq!(snapshot.discovery, 42);
    assert_eq!(snapshot.events, 7);

    let mut retained = ProducedSnapshot::default();
    assert!(retained.replace_with(snapshot));
    assert!(!retained.replace_with(ProducedSnapshot {
        discovery: snapshot.discovery - 1,
        ..snapshot
    }));
    assert!(!retained.replace_with(ProducedSnapshot {
        events: snapshot.events - 1,
        ..snapshot
    }));
    assert_eq!(retained, snapshot);
}

#[test]
fn return_failure_suppresses_its_entry_without_blocking_another_slot() {
    for (object_has_unsafe, target_abi, expected_entry) in [
        (false, ElfAbi::Lp64, "p11_entry"),
        (true, ElfAbi::Ilp32, "p11_entry_ia32"),
    ] {
        let slots = [test_slot(0), test_slot(1)];
        let mut attempted = Vec::new();
        let outcome = attach_targets_with(
            &slots,
            CapturePolicy::Allowlisted,
            object_has_unsafe,
            |_| Ok(target_abi),
            |program, slot, _| {
                attempted.push((program, slot.index));
                if program == "p11_return" && slot.index == 0 {
                    anyhow::bail!("injected return failure")
                }
                Ok(())
            },
            |_| Some(10),
        )
        .unwrap();

        assert_eq!(
            outcome.successful,
            [(1, ProbeSide::Return), (1, ProbeSide::Entry)]
                .into_iter()
                .collect(),
            "slot 1 gets its entry/return pair"
        );
        assert_eq!(outcome.failures.len(), 1);
        assert_eq!(outcome.failures[0].0, 0);
        assert_eq!(outcome.completed, [(1, Some(10))]);
        assert_eq!(
            attempted,
            [("p11_return", 0), ("p11_return", 1), (expected_entry, 1),]
        );
    }
}

#[test]
fn journal_singles_attach_attempts_the_journal_pair() {
    // The singles half of Session::attach_targets over a journal session:
    // every slot attempts its journal return then its journal entry, and
    // ordinary root names are never attempted. Journal entry selection is
    // the single journal program (no template/ia32 variants).
    let slots = [test_slot(0), test_slot(1)];
    let mut attempted = Vec::new();
    let outcome = attach_targets_observed_with_roots_journal(
        &slots,
        CapturePolicy::Allowlisted,
        false,
        StaticRoots::Detailed,
        None,
        true,
        false,
        |_| Ok(ElfAbi::Lp64),
        |program, slot, _| {
            pid_continuity::NativeAttempt::run(pid_continuity::comparable_monotonic_ns, || {
                attempted.push((program, slot.index));
                Ok(())
            })
        },
        |_| Some(10),
    )
    .unwrap();
    assert_eq!(
        attempted,
        [
            ("p11_return_journal", 0),
            ("p11_return_journal", 1),
            ("p11_entry_journal", 0),
            ("p11_entry_journal", 1),
        ]
    );
    assert!(
        attempted
            .iter()
            .all(|(program, _)| ["p11_entry_journal", "p11_return_journal"].contains(program)),
        "no ordinary root is attempted: {attempted:?}"
    );
    assert_eq!(
        outcome.successful,
        [
            (0, ProbeSide::Return),
            (0, ProbeSide::Entry),
            (1, ProbeSide::Return),
            (1, ProbeSide::Entry),
        ]
        .into_iter()
        .collect(),
        "each slot gains its journal entry/return pair"
    );
    assert_eq!(outcome.completed, [(0, Some(10)), (1, Some(10))]);
    assert!(outcome.failures.is_empty() && !outcome.exhausted);
}

#[test]
fn fd_exhaustion_stops_further_attach_with_one_summary() {
    let slots = [test_slot(0), test_slot(1), test_slot(2)];
    let mut attempted = Vec::new();
    let outcome = attach_targets_with(
        &slots,
        CapturePolicy::Allowlisted,
        false,
        |_| Ok(ElfAbi::Lp64),
        |program, slot, _| {
            attempted.push((program, slot.index));
            if slot.index == 1 {
                let exhausted = std::io::Error::from_raw_os_error(libc::EMFILE);
                return Err(anyhow::Error::new(exhausted).context("bpf_link_create failed"));
            }
            Ok(())
        },
        |_| Some(10),
    )
    .unwrap();

    assert_eq!(attempted, [("p11_return", 0), ("p11_return", 1)]);
    assert!(outcome.exhausted);
    // One summary first, then every unfinished slot explicitly: slot 0
    // keeps only a return link and slot 2 was never attempted.
    assert_eq!(
        outcome
            .failures
            .iter()
            .map(|(slot, _)| *slot)
            .collect::<Vec<_>>(),
        [1, 0, 2]
    );
    assert_eq!(outcome.failures[0].0, 1);
    for (slot, reason) in &outcome.failures[1..] {
        assert!(
            reason.contains(&format!("before slot {slot} was fully attached")),
            "slot {slot} must fail explicitly: {reason}"
        );
    }
    assert!(
        outcome.failures[0]
            .1
            .contains("fd table exhausted attaching slot 1"),
        "unexpected summary: {}",
        outcome.failures[0].1
    );
    assert!(
        outcome.failures[0].1.contains("ulimit -n"),
        "summary must name the remedy: {}",
        outcome.failures[0].1
    );
}

/// View-collapse fix6 A3 (owner 20:25): a full system file table
/// (ENFILE) is fd exhaustion exactly like a full process table
/// (EMFILE): every further link would fail identically, so the run
/// must stop with the exhaustion summary, not with per-slot errors.
#[test]
fn fd_exhaustion_matches_enfile_like_emfile() {
    for errno in [libc::EMFILE, libc::ENFILE] {
        let error = anyhow::Error::new(std::io::Error::from_raw_os_error(errno))
            .context("bpf_link_create failed");
        assert!(
            is_fd_exhaustion(&error),
            "errno {errno} must read as fd exhaustion"
        );
    }
    for errno in [libc::EPERM, libc::EINVAL, libc::ENOTSUP] {
        let error = anyhow::Error::new(std::io::Error::from_raw_os_error(errno))
            .context("bpf_link_create failed");
        assert!(
            !is_fd_exhaustion(&error),
            "errno {errno} must not read as fd exhaustion"
        );
    }
}

/// The exhaustion summary names the right table: EMFILE keeps the
/// process-limit remedy byte-identical, while ENFILE names the system
/// table instead of misdirecting to `ulimit`.
#[test]
fn fd_exhaustion_summary_names_the_full_table() {
    for (errno, remedy) in [
        (libc::EMFILE, "raise RLIMIT_NOFILE (ulimit -n) and retry"),
        (libc::ENFILE, "the system file table is full (ENFILE)"),
    ] {
        let slots = [test_slot(0), test_slot(1)];
        let outcome = attach_targets_with(
            &slots,
            CapturePolicy::Allowlisted,
            false,
            |_| Ok(ElfAbi::Lp64),
            |_, slot, _| {
                if slot.index == 0 {
                    let exhausted = std::io::Error::from_raw_os_error(errno);
                    return Err(anyhow::Error::new(exhausted).context("bpf_link_create failed"));
                }
                Ok(())
            },
            |_| Some(10),
        )
        .unwrap();
        assert!(outcome.exhausted, "errno {errno} must exhaust");
        assert!(
            outcome.failures[0]
                .1
                .contains("fd table exhausted attaching slot 0"),
            "errno {errno} keeps the summary shape: {}",
            outcome.failures[0].1
        );
        assert!(
            outcome.failures[0].1.contains(remedy),
            "errno {errno} must name its remedy: {}",
            outcome.failures[0].1
        );
    }
}

/// View-collapse fix6 A3 (owner 20:25): the attach outcome reports
/// exactly which slots exhaustion left unfinished, so the engine can
/// withhold those for a next-tick retry while real failures stay
/// terminal. Slot 0 fails really (EPERM) before slot 1 exhausts the
/// table: only slots 1 and 2 wait.
#[test]
fn exhausted_slots_report_unfinished_for_retry() {
    for errno in [libc::EMFILE, libc::ENFILE] {
        let slots = [test_slot(0), test_slot(1), test_slot(2)];
        let outcome = attach_targets_with(
            &slots,
            CapturePolicy::Allowlisted,
            false,
            |_| Ok(ElfAbi::Lp64),
            |_, slot, _| {
                if slot.index == 0 {
                    let denied = std::io::Error::from_raw_os_error(libc::EPERM);
                    return Err(anyhow::Error::new(denied).context("bpf_link_create failed"));
                }
                if slot.index == 1 {
                    let exhausted = std::io::Error::from_raw_os_error(errno);
                    return Err(anyhow::Error::new(exhausted).context("bpf_link_create failed"));
                }
                Ok(())
            },
            |_| Some(10),
        )
        .unwrap();
        assert!(outcome.exhausted, "errno {errno} must exhaust");
        assert_eq!(
            outcome.exhausted_slots,
            BTreeSet::from([1, 2]),
            "errno {errno}: only exhaustion-unfinished slots wait"
        );
        assert!(
            outcome.failures.iter().any(|(slot, _)| *slot == 0),
            "the real failure stays reported: {:?}",
            outcome.failures
        );
    }
}

/// Entry-side exhaustion leaves earlier completed slots alone: slots 0
/// and 1 pair fully, slot 2's entry exhausts, and only slots 2 and 3
/// wait for the next tick.
#[test]
fn exhausted_slots_spare_completed_pairs() {
    let slots = [test_slot(0), test_slot(1), test_slot(2), test_slot(3)];
    let outcome = attach_targets_with(
        &slots,
        CapturePolicy::Allowlisted,
        false,
        |_| Ok(ElfAbi::Lp64),
        |program, slot, _| {
            if program == "p11_entry" && slot.index == 2 {
                let exhausted = std::io::Error::from_raw_os_error(libc::EMFILE);
                return Err(anyhow::Error::new(exhausted).context("bpf_link_create failed"));
            }
            Ok(())
        },
        |_| Some(10),
    )
    .unwrap();
    assert!(outcome.exhausted);
    assert_eq!(
        outcome.completed,
        [(0, Some(10)), (1, Some(10))],
        "completed pairs stay completed: {:?}",
        outcome.completed
    );
    assert_eq!(
        outcome.exhausted_slots,
        BTreeSet::from([2, 3]),
        "only the unfinished tail waits"
    );
}

/// Multi back end: group exhaustion reports every uncompleted member
/// for retry while completed groups stay attached. Group /b.so's
/// entry exhausts after /a.so paired fully: only slots 2 and 3 wait,
/// on EMFILE and on ENFILE alike.
#[test]
fn multi_exhausted_slots_report_uncompleted_members_for_retry() {
    for errno in [libc::EMFILE, libc::ENFILE] {
        let (slots, targets) = two_groups();
        let groups = group_static_slots(&slots, CapturePolicy::Allowlisted, false, &targets);
        let mock = MockGroup {
            calls: std::cell::RefCell::new(Vec::new()),
            fail: Box::new(move |path, _, is_return| {
                (path == "/b.so" && !is_return).then(|| io::Error::from_raw_os_error(errno))
            }),
        };
        let (_bundles, outcome) =
            attach_target_groups_with(&groups, |_| Some(7), mock.leaf()).unwrap();
        assert!(outcome.exhausted, "errno {errno} must exhaust");
        assert_eq!(
            outcome
                .completed
                .iter()
                .map(|(slot, _)| *slot)
                .collect::<Vec<_>>(),
            [0, 1],
            "errno {errno}: the completed group stays completed"
        );
        assert_eq!(
            outcome.exhausted_slots,
            BTreeSet::from([2, 3]),
            "errno {errno}: only the unfinished group waits"
        );
    }
}

/// View-collapse fix8 F1 (codex blocking, scheduler seam): multi
/// groups run in path/program order, independently of plan slot
/// order — so exhaustion does NOT imply an index suffix. With the
/// path order reversed (slots 2,3 in `/a.so` attach first, slots
/// 0,1 in `/b.so` exhaust), the completed group keeps its higher
/// indices, the unfinished group waits, and every submitted cookie
/// still names its own slot. The engine twin below proves the plan
/// honors the same alignment after the withhold.
#[test]
fn review_multi_exhaustion_can_precede_completed_indices() {
    let slots = vec![
        group_slot(0, 1, SlotSemantics::COUNT_ONLY),
        group_slot(1, 1, SlotSemantics::COUNT_ONLY),
        group_slot(2, 2, SlotSemantics::COUNT_ONLY),
        group_slot(3, 2, SlotSemantics::COUNT_ONLY),
    ];
    let targets = group_targets(&[
        (0, "/b.so", ElfAbi::Lp64),
        (1, "/b.so", ElfAbi::Lp64),
        (2, "/a.so", ElfAbi::Lp64),
        (3, "/a.so", ElfAbi::Lp64),
    ]);
    let groups = group_static_slots(&slots, CapturePolicy::Allowlisted, false, &targets);
    assert_eq!(groups.len(), 2);
    assert_eq!(group_member_indices(&groups[0]), vec![2, 3]);
    assert_eq!(group_member_indices(&groups[1]), vec![0, 1]);
    let mock = MockGroup {
        calls: std::cell::RefCell::new(Vec::new()),
        fail: Box::new(move |path, _, is_return| {
            (path == "/b.so" && !is_return).then(|| io::Error::from_raw_os_error(libc::EMFILE))
        }),
    };
    let (bundles, outcome) = attach_target_groups_with(&groups, |_| Some(7), mock.leaf()).unwrap();
    assert!(outcome.exhausted, "the /b.so entry must exhaust");
    assert_eq!(
        outcome
            .completed
            .iter()
            .map(|(slot, _)| *slot)
            .collect::<Vec<_>>(),
        [2, 3],
        "the completed group keeps its higher indices"
    );
    assert_eq!(
        outcome.exhausted_slots,
        BTreeSet::from([0, 1]),
        "only the unfinished group waits"
    );
    // Every submitted cookie names its own slot: the completed
    // group's links route to 2 and 3, never to a shifted index.
    for (program, is_return, sites) in mock.calls.borrow().iter() {
        for (offset, cookie) in sites {
            let slot = p11scope_ebpf_common::cookie_slot(*cookie);
            let member = groups
                .iter()
                .flat_map(|group| &group.members)
                .find(|member| member.offset == *offset)
                .unwrap_or_else(|| panic!("{program} site {offset:#x} is grouped"));
            assert_eq!(
                slot, member.slot.index,
                "{program} (return={is_return}): cookie names its own slot"
            );
        }
    }
    // The exhausted group's return side attached before its entry
    // side failed: the caller detaches those partial links (the
    // engine's `detach_failed_slots`), so a return bundle for the
    // unfinished members is kept. Entry bundles belong only to
    // completed members.
    assert!(
        bundles
            .iter()
            .any(|bundle| bundle.program == "p11_return" && bundle.slots == vec![0, 1]),
        "the unfinished group's partial return links are kept for detach: {bundles:?}"
    );
    assert!(
        bundles
            .iter()
            .filter(|bundle| bundle.program == "p11_entry")
            .all(|bundle| bundle.slots.iter().all(|slot| *slot == 2 || *slot == 3)),
        "entry bundles belong entirely to completed members: {bundles:?}"
    );
}

fn aya_attach_errno(errno: i32) -> aya::programs::ProgramError {
    aya::programs::ProgramError::SyscallError(aya::sys::SyscallError {
        call: "perf_event_open",
        io_error: io::Error::from_raw_os_error(errno),
    })
}

#[test]
fn static_attach_context_preserves_aya_errno() {
    let error = static_attach_error("p11_return", &test_slot(2), aya_attach_errno(libc::EMFILE));
    assert!(
        is_fd_exhaustion(&error),
        "Aya's typed EMFILE must survive: {error:#}"
    );
    assert!(
        error
            .to_string()
            .contains("p11_return at /proc/self/fd/42+0x20")
    );
    assert!(error.chain().any(|cause| {
        cause
            .downcast_ref::<aya::programs::ProgramError>()
            .is_some()
    }));
}

#[test]
fn typed_aya_fd_exhaustion_stops_return_and_entry_passes() {
    for (failed_program, failed_slot) in [("p11_return", 2), ("p11_entry", 1)] {
        let slots = [test_slot(0), test_slot(1), test_slot(2), test_slot(3)];
        let mut attempted = Vec::new();
        let mut completions = Vec::new();
        let outcome = attach_targets_with(
            &slots,
            CapturePolicy::Allowlisted,
            false,
            |_| Ok(ElfAbi::Lp64),
            |program, slot, _| {
                attempted.push((program, slot.index));
                if program == failed_program && slot.index == failed_slot {
                    return Err(static_attach_error(
                        program,
                        slot,
                        aya_attach_errno(libc::EMFILE),
                    ));
                }
                Ok(())
            },
            |slot| {
                completions.push(slot.index);
                Some(100 + u64::from(slot.index))
            },
        )
        .unwrap();

        assert!(
            outcome.exhausted,
            "{failed_program} must stop after typed Aya EMFILE"
        );
        // The summary is first; every unfinished slot follows explicitly.
        let expected_failures: &[u32] = if failed_program == "p11_return" {
            &[2, 0, 1, 3]
        } else {
            &[1, 2, 3]
        };
        assert_eq!(
            outcome
                .failures
                .iter()
                .map(|(slot, _)| *slot)
                .collect::<Vec<_>>(),
            expected_failures
        );
        assert_eq!(outcome.failures[0].0, failed_slot);
        assert!(outcome.failures[0].1.contains("fd table exhausted"));
        assert!(
            outcome.failures[0].1.contains("perf_event_open"),
            "original cause lost: {}",
            outcome.failures[0].1
        );
        assert!(outcome.failures[0].1.contains("/proc/self/fd/42"));
        assert!(
            outcome.failures[0].1.contains("os error 24"),
            "original errno lost: {}",
            outcome.failures[0].1
        );
        if failed_program == "p11_return" {
            assert_eq!(
                attempted,
                [("p11_return", 0), ("p11_return", 1), ("p11_return", 2)]
            );
            assert_eq!(
                outcome.successful,
                [(0, ProbeSide::Return), (1, ProbeSide::Return)]
                    .into_iter()
                    .collect()
            );
            assert!(outcome.completed.is_empty());
            assert!(completions.is_empty());
        } else {
            assert_eq!(
                attempted,
                [
                    ("p11_return", 0),
                    ("p11_return", 1),
                    ("p11_return", 2),
                    ("p11_return", 3),
                    ("p11_entry", 0),
                    ("p11_entry", 1)
                ]
            );
            assert_eq!(
                outcome.successful,
                [
                    (0, ProbeSide::Return),
                    (1, ProbeSide::Return),
                    (2, ProbeSide::Return),
                    (3, ProbeSide::Return),
                    (0, ProbeSide::Entry)
                ]
                .into_iter()
                .collect()
            );
            assert_eq!(outcome.completed, [(0, Some(100))]);
            assert_eq!(completions, [0]);
        }
    }
}

#[test]
fn typed_aya_fd_exhaustion_fails_every_unfinished_slot_explicitly() {
    // Callers detach and deactivate exactly the failed indices. After an
    // exhaustion stop, a slot left out of both lists would stay active and
    // link-less, or keep a return that can never pair with an entry.
    for (object_has_unsafe, failed_program, failed_slot) in [
        (false, "p11_return", 0),
        (false, "p11_return", 2),
        (false, "p11_return", 3),
        (false, "p11_entry", 0),
        (false, "p11_entry", 1),
        (false, "p11_entry", 3),
        // Unsafe objects select one of several entry programs per slot; any
        // entry-side exhaustion must still settle every slot.
        (true, "p11_return", 1),
        (true, "entry", 0),
        (true, "entry", 2),
    ] {
        let slots = [test_slot(0), test_slot(1), test_slot(2), test_slot(3)];
        let outcome = attach_targets_with(
            &slots,
            CapturePolicy::Allowlisted,
            object_has_unsafe,
            |_| Ok(ElfAbi::Lp64),
            |program, slot, _| {
                let failing = if failed_program == "entry" {
                    program != "p11_return"
                } else {
                    program == failed_program
                };
                if failing && slot.index == failed_slot {
                    return Err(static_attach_error(
                        program,
                        slot,
                        aya_attach_errno(libc::EMFILE),
                    ));
                }
                Ok(())
            },
            |slot| Some(100 + u64::from(slot.index)),
        )
        .unwrap();

        let case = format!(
            "{failed_program} exhausted at slot {failed_slot} (unsafe object: {object_has_unsafe})"
        );
        assert!(outcome.exhausted, "{case}");
        assert_eq!(outcome.failures[0].0, failed_slot, "{case}");
        assert!(
            outcome.failures[0]
                .1
                .contains(&format!("fd table exhausted attaching slot {failed_slot}")),
            "{case}: the summary stays first: {}",
            outcome.failures[0].1
        );
        let completed: BTreeSet<u32> = outcome.completed.iter().map(|(slot, _)| *slot).collect();
        let failed: Vec<u32> = outcome.failures.iter().map(|(slot, _)| *slot).collect();
        let failed_set: BTreeSet<u32> = failed.iter().copied().collect();
        assert_eq!(
            failed.len(),
            failed_set.len(),
            "{case}: one record per slot"
        );
        assert!(completed.is_disjoint(&failed_set), "{case}");
        assert_eq!(
            completed
                .union(&failed_set)
                .copied()
                .collect::<BTreeSet<_>>(),
            (0..4).collect(),
            "{case}: every slot is a completed pair or an explicit failure"
        );
        for (slot, reason) in &outcome.failures[1..] {
            assert!(
                reason.contains(&format!(
                    "fd table exhausted before slot {slot} was fully attached"
                )) && reason.contains("ulimit -n"),
                "{case}: slot {slot} must fail explicitly, never silently: {reason}"
            );
        }
        // Every retained link belongs to a completed pair or to a failed
        // slot that the caller now detaches; nothing is orphaned.
        for (slot, _) in &outcome.successful {
            assert!(
                completed.contains(slot) || failed_set.contains(slot),
                "{case}: link for slot {slot} has no owner"
            );
        }
    }
}

#[test]
fn emfile_text_without_typed_errno_continues_per_slot() {
    let mut attempted = Vec::new();
    let outcome = attach_targets_with(
        &[test_slot(0), test_slot(1)],
        CapturePolicy::Allowlisted,
        false,
        |_| Ok(ElfAbi::Lp64),
        |program, slot, _| {
            attempted.push((program, slot.index));
            if program == "p11_return" && slot.index == 0 {
                bail!("diagnostic mentions EMFILE, but has no errno cause");
            }
            Ok(())
        },
        |_| Some(10),
    )
    .unwrap();
    assert!(!outcome.exhausted);
    assert_eq!(outcome.failures.len(), 1);
    assert_eq!(
        outcome.successful,
        [(1, ProbeSide::Return), (1, ProbeSide::Entry)]
            .into_iter()
            .collect()
    );
    assert_eq!(outcome.completed, [(1, Some(10))]);
    assert_eq!(
        attempted,
        [("p11_return", 0), ("p11_return", 1), ("p11_entry", 1)]
    );
}

#[test]
fn typed_aya_einval_continues_per_slot() {
    let mut attempted = Vec::new();
    let outcome = attach_targets_with(
        &[test_slot(0), test_slot(1)],
        CapturePolicy::Allowlisted,
        false,
        |_| Ok(ElfAbi::Lp64),
        |program, slot, _| {
            attempted.push((program, slot.index));
            if program == "p11_return" && slot.index == 0 {
                return Err(static_attach_error(
                    program,
                    slot,
                    aya_attach_errno(libc::EINVAL),
                ));
            }
            Ok(())
        },
        |_| Some(10),
    )
    .unwrap();
    assert!(!outcome.exhausted);
    assert_eq!(outcome.failures.len(), 1);
    assert!(outcome.failures[0].1.contains("perf_event_open"));
    assert_eq!(
        outcome.successful,
        [(1, ProbeSide::Return), (1, ProbeSide::Entry)]
            .into_iter()
            .collect()
    );
    assert_eq!(outcome.completed, [(1, Some(10))]);
    assert_eq!(
        attempted,
        [("p11_return", 0), ("p11_return", 1), ("p11_entry", 1)]
    );
}

#[test]
fn diagnostic_mixed_targets_select_one_width_matched_entry_each() {
    let mut dependency = test_slot(1);
    dependency.object = PinnedObjectId(1);
    let slots = [test_slot(0), dependency];
    let mut attempted = Vec::new();
    let outcome = attach_targets_with(
        &slots,
        CapturePolicy::Allowlisted,
        true,
        |slot| {
            Ok(if slot.object == crate::plan::TEST_PINNED_OBJECT {
                ElfAbi::Lp64
            } else {
                ElfAbi::Ilp32
            })
        },
        |program, slot, _| {
            attempted.push((program, slot.index));
            Ok(())
        },
        |_| Some(10),
    )
    .unwrap();

    assert_eq!(
        attempted,
        [
            ("p11_return", 0),
            ("p11_return", 1),
            ("p11_entry", 0),
            ("p11_entry_ia32", 1),
        ]
    );
    assert_eq!(outcome.completed, [(0, Some(10)), (1, Some(10))]);
}

#[test]
fn missing_pinned_target_abi_refuses_before_any_return_attach() {
    let slots = [test_slot(0), test_slot(1)];
    let mut attempted = Vec::new();
    let error = attach_targets_with(
        &slots,
        CapturePolicy::Allowlisted,
        true,
        |slot| {
            if slot.index == 1 {
                anyhow::bail!("object was not pinned")
            }
            Ok(ElfAbi::Lp64)
        },
        |program, slot, _| {
            attempted.push((program, slot.index));
            Ok(())
        },
        |_| Some(10),
    )
    .unwrap_err();

    assert_eq!(error.to_string(), "object was not pinned");
    assert!(attempted.is_empty());
}

#[test]
fn entry_failure_records_only_the_successful_return_endpoint() {
    let outcome = attach_targets_with(
        &[test_slot(0)],
        CapturePolicy::Allowlisted,
        false,
        |_| Ok(ElfAbi::Lp64),
        |program, _, _| {
            if program == "p11_entry" {
                anyhow::bail!("injected entry failure")
            }
            Ok(())
        },
        |_| Some(10),
    )
    .unwrap();

    assert_eq!(
        outcome.successful,
        [(0, ProbeSide::Return)].into_iter().collect()
    );
    assert_eq!(outcome.failures.len(), 1);
    assert!(outcome.completed.is_empty());
}

#[test]
fn first_attach_begins_at_each_slots_own_attach_round() {
    let round = |slots: Vec<u32>, started_ns| pid_continuity::AttachRound {
        slots,
        started_ns,
        last_call_ns: None,
    };
    let rounds = [
        round(vec![0], Some(40)),
        round(vec![1, 2], Some(60)),
        round(vec![3], None),
        round(vec![2], Some(50)),
    ];
    // A later slot of one batch begins at its own round, not the batch.
    assert_eq!(slot_attach_began(&rounds, 0, Some(10)), Some(40));
    assert_eq!(slot_attach_began(&rounds, 1, Some(10)), Some(60));
    // Two rounds for one slot: the earlier start bounds it.
    assert_eq!(slot_attach_began(&rounds, 2, Some(10)), Some(50));
    // No usable round clock: the batch begin still bounds it.
    assert_eq!(slot_attach_began(&rounds, 3, Some(10)), Some(10));
    assert_eq!(slot_attach_began(&rounds, 4, Some(10)), Some(10));
    assert_eq!(slot_attach_began(&rounds, 4, None), None);
}

#[test]
fn static_slot_completion_is_timestamped_before_later_slot_work() {
    let slots = [test_slot(0), test_slot(1)];
    let events = std::cell::RefCell::new(Vec::new());
    let timestamp = std::cell::Cell::new(20u64);
    let outcome = attach_targets_with(
        &slots,
        CapturePolicy::Allowlisted,
        false,
        |_| Ok(ElfAbi::Lp64),
        |program, slot, _| {
            events.borrow_mut().push((program, slot.index));
            Ok(())
        },
        |slot: &Slot| {
            let now = timestamp.get();
            timestamp.set(now + 10);
            events.borrow_mut().push(("completed", slot.index));
            Some(now)
        },
    )
    .unwrap();

    assert_eq!(outcome.completed, [(0, Some(20)), (1, Some(30))]);
    assert_eq!(
        *events.borrow(),
        [
            ("p11_return", 0),
            ("p11_return", 1),
            ("p11_entry", 0),
            ("completed", 0),
            ("p11_entry", 1),
            ("completed", 1),
        ],
        "each completion clock is read immediately after its successful slot pair"
    );
}

#[test]
fn replacing_a_slot_does_not_double_count_successful_endpoint_history() {
    let initial = attach_targets_with(
        &[test_slot(0)],
        CapturePolicy::Allowlisted,
        false,
        |_| Ok(ElfAbi::Lp64),
        |_, _, _| Ok(()),
        |_| Some(10),
    )
    .unwrap();
    let mut history = initial.successful;
    assert_eq!(history.len(), 2);

    let replacement = attach_targets_with(
        &[test_slot(0)],
        CapturePolicy::Allowlisted,
        false,
        |_| Ok(ElfAbi::Lp64),
        |_, _, _| Ok(()),
        |_| Some(20),
    )
    .unwrap();
    history.extend(replacement.successful);
    assert_eq!(
        history.len(),
        2,
        "the same slot's return/entry endpoint identities are lifetime-deduplicated"
    );

    let new_slot = attach_targets_with(
        &[test_slot(1)],
        CapturePolicy::Allowlisted,
        false,
        |_| Ok(ElfAbi::Lp64),
        |_, _, _| Ok(()),
        |_| Some(30),
    )
    .unwrap();
    history.extend(new_slot.successful);
    assert_eq!(history.len(), 4);
}

#[test]
fn terminal_detach_orders_every_static_and_dynamic_link_and_keeps_going_after_error() {
    let mut attempted = Vec::new();
    let errors = detach_selected_with(
        vec![
            (ProducerProgram::UProbe("p11_return"), "return-2"),
            (
                ProducerProgram::UProbe("interface_list_entry"),
                "interface-list-entry-1",
            ),
            (
                ProducerProgram::UProbe("interface_list_return"),
                "interface-list-return-1",
            ),
            (ProducerProgram::BtfTracePoint("task_newtask"), "newtask-2"),
            (
                ProducerProgram::UProbe("p11_entry_template_pair"),
                "template-pair-2",
            ),
            (ProducerProgram::UProbe("dl_debug_state"), "loader-1"),
            (ProducerProgram::UProbe("p11_entry"), "lp64-entry-2"),
            (
                ProducerProgram::UProbe("function_list_entry"),
                "function-list-entry-1",
            ),
            (
                ProducerProgram::UProbe("function_list_return"),
                "function-list-return-1",
            ),
            (
                ProducerProgram::UProbe("p11_entry_template_types"),
                "template-types-1",
            ),
            (
                ProducerProgram::UProbe("interface_entry"),
                "interface-entry-1",
            ),
            (
                ProducerProgram::UProbe("interface_return"),
                "interface-return-1",
            ),
            (ProducerProgram::UProbe("p11_entry_ia32"), "ilp32-entry-1"),
            (ProducerProgram::UProbe("p11_entry_template"), "template-2"),
            (
                ProducerProgram::UProbe("interface_list_entry"),
                "interface-list-entry-2",
            ),
            (
                ProducerProgram::UProbe("interface_list_return"),
                "interface-list-return-2",
            ),
            (ProducerProgram::UProbe("p11_return"), "return-1"),
            (
                ProducerProgram::UProbe("p11_entry_template_pair"),
                "template-pair-1",
            ),
            (ProducerProgram::UProbe("dl_debug_state"), "loader-2"),
            (ProducerProgram::UProbe("p11_entry"), "lp64-entry-1"),
            (
                ProducerProgram::UProbe("function_list_entry"),
                "function-list-entry-2",
            ),
            (
                ProducerProgram::UProbe("function_list_return"),
                "function-list-return-2",
            ),
            (
                ProducerProgram::UProbe("p11_entry_template_types"),
                "template-types-2",
            ),
            (ProducerProgram::BtfTracePoint("task_newtask"), "newtask-1"),
            (
                ProducerProgram::UProbe("interface_entry"),
                "interface-entry-2",
            ),
            (
                ProducerProgram::UProbe("interface_return"),
                "interface-return-2",
            ),
            (ProducerProgram::UProbe("p11_entry_ia32"), "ilp32-entry-2"),
            (ProducerProgram::UProbe("p11_entry_template"), "template-1"),
        ],
        |link| {
            attempted.push(link);
            if link == "template-types-1" {
                anyhow::bail!("injected detach failure")
            }
            Ok(())
        },
    );
    assert_eq!(errors.len(), 1);
    assert_eq!(errors[0].to_string(), "injected detach failure");
    assert_eq!(
        attempted,
        [
            "lp64-entry-2",
            "lp64-entry-1",
            "ilp32-entry-1",
            "ilp32-entry-2",
            "template-2",
            "template-1",
            "template-types-1",
            "template-types-2",
            "template-pair-2",
            "template-pair-1",
            "newtask-2",
            "newtask-1",
            "return-2",
            "return-1",
            "interface-list-entry-1",
            "interface-list-return-1",
            "loader-1",
            "function-list-entry-1",
            "function-list-return-1",
            "interface-entry-1",
            "interface-return-1",
            "interface-list-entry-2",
            "interface-list-return-2",
            "loader-2",
            "function-list-entry-2",
            "function-list-return-2",
            "interface-entry-2",
            "interface-return-2",
        ],
        "every registered link is attempted once and paired entries precede returns"
    );
    assert_eq!(attempted.iter().copied().collect::<BTreeSet<_>>().len(), 28);
}

#[test]
fn immutable_map_inventory_covers_every_authorization_input() {
    assert_eq!(
        BASE_POLICY_MAPS.map(|(name, _)| name),
        [
            "CONFIG",
            "PID_FILTER",
            "CGROUP_FILTER",
            "DESCRIPTORS",
            "ASYNC_FUNCTIONS",
            "MECH_SHAPE",
            "TAIL_CALLS",
            "STACK_GUARD",
            "OBJECT_DESCRIPTORS",
            "OBJECT_ZERO",
        ]
    );
    assert_eq!(
        FEATURE_POLICY_MAPS.map(|(name, _)| name),
        ["ATTR_BOOL_BITS", "PAIR_CALLS"]
    );
    assert_eq!(TAIL_POLICY_MAP, "TAIL_CALLS");
    assert_eq!(PAIR_POLICY_MAP, "PAIR_CALLS");
}

#[test]
fn map_freeze_syscall_attribute_is_only_the_u32_fd() {
    assert_eq!(std::mem::size_of::<BpfMapFreezeAttr>(), 4);
    assert_eq!(std::mem::align_of::<BpfMapFreezeAttr>(), 4);
    assert_eq!(std::mem::offset_of!(BpfMapFreezeAttr, map_fd), 0);
}

#[test]
fn program_array_readback_distinguishes_empty_from_failure() {
    assert_eq!(
        program_array_lookup_result("TAIL_CALLS", 0, 37, Ok(())).unwrap(),
        Some(37)
    );
    assert_eq!(
        program_array_lookup_result(
            "TAIL_CALLS",
            0,
            0,
            Err(std::io::Error::from_raw_os_error(libc::ENOENT)),
        )
        .unwrap(),
        None
    );

    let error = program_array_lookup_result(
        "TAIL_CALLS",
        0,
        0,
        Err(std::io::Error::from_raw_os_error(libc::EPERM)),
    )
    .unwrap_err();
    let rendered = format!("{error:#}");
    assert!(rendered.contains("reading back TAIL_CALLS[0]"));
    assert!(rendered.contains("Operation not permitted"));
}

#[test]
fn map_element_lookup_attribute_matches_the_kernel_abi() {
    assert_eq!(std::mem::size_of::<BpfMapElementAttr>(), 32);
    assert_eq!(std::mem::align_of::<BpfMapElementAttr>(), 8);
    assert_eq!(std::mem::offset_of!(BpfMapElementAttr, map_fd), 0);
    assert_eq!(std::mem::offset_of!(BpfMapElementAttr, key), 8);
    assert_eq!(std::mem::offset_of!(BpfMapElementAttr, value), 16);
    assert_eq!(std::mem::offset_of!(BpfMapElementAttr, flags), 24);
}

#[test]
fn safe_capture_entry_program_selection_never_uses_unsafe_templates() {
    let diagnostic = |semantics, policy, abi| entry_program(semantics, policy, true, abi);
    assert_eq!(
        diagnostic(
            &SlotSemantics::COUNT_ONLY,
            CapturePolicy::Allowlisted,
            ElfAbi::Lp64,
        ),
        "p11_entry"
    );
    for policy in [
        CapturePolicy::Allowlisted,
        CapturePolicy::AggregateOnly,
        CapturePolicy::UnsafeUnvalidatedMetadata,
    ] {
        assert_eq!(
            diagnostic(&SlotSemantics::COUNT_ONLY, policy, ElfAbi::Ilp32),
            "p11_entry_ia32"
        );
        assert_eq!(
            entry_program(&SlotSemantics::COUNT_ONLY, policy, false, ElfAbi::Ilp32),
            "p11_entry",
            "the default object keeps its mixed-ABI ordinary entry"
        );
    }

    let mut template = SlotSemantics::COUNT_ONLY;
    template.template0_arg = 1;
    assert_eq!(
        diagnostic(
            &template,
            CapturePolicy::UnsafeUnvalidatedMetadata,
            ElfAbi::Lp64,
        ),
        "p11_entry_template"
    );
    assert_eq!(
        diagnostic(&template, CapturePolicy::Allowlisted, ElfAbi::Lp64),
        "p11_entry"
    );
    assert_eq!(
        diagnostic(&template, CapturePolicy::AggregateOnly, ElfAbi::Lp64),
        "p11_entry"
    );

    let mut second_template = SlotSemantics::COUNT_ONLY;
    second_template.template0_arg = 2;
    second_template.template1_arg = 4;
    assert_eq!(
        diagnostic(
            &second_template,
            CapturePolicy::UnsafeUnvalidatedMetadata,
            ElfAbi::Ilp32,
        ),
        "p11_entry_template_pair"
    );

    let mut types_only = SlotSemantics::COUNT_ONLY;
    types_only.template0_arg = 2;
    types_only.semantic_flags = p11scope_ebpf_common::semantic_flags::TEMPLATE0_TYPES_ONLY;
    assert_eq!(
        diagnostic(
            &types_only,
            CapturePolicy::UnsafeUnvalidatedMetadata,
            ElfAbi::Ilp32,
        ),
        "p11_entry_template_types"
    );

    let mut async_call = SlotSemantics::COUNT_ONLY;
    async_call.async_name_arg = 1;
    assert_ne!(async_call.async_name_arg, ARG_NONE);
    assert_eq!(
        diagnostic(
            &async_call,
            CapturePolicy::UnsafeUnvalidatedMetadata,
            ElfAbi::Ilp32,
        ),
        "p11_entry_ia32"
    );
}

#[test]
fn safe_capture_exact_async_catalog_preserves_ids_and_rejects_unknown_names() {
    let catalog = standard_async_catalog().unwrap();
    let exact = p11scope_ebpf_common::FunctionNameKey::from_bytes(b"C_Encrypt\0").unwrap();
    let unknown = p11scope_ebpf_common::FunctionNameKey::from_bytes(b"C_EncryptX\0").unwrap();

    assert_eq!(catalog.len(), 104);
    assert_eq!(catalog.get(&exact), Some(&30));
    assert_eq!(catalog.get(&unknown), None);
}

#[test]
fn safe_capture_internal_output_correlation_values_do_not_enter_trace_output() {
    let raw_session = 0xdead_beef_cafe_babe;
    let raw_async_id = 0xfeed_face_1234_5678;
    let event = p11scope_ebpf_common::Event {
        session: raw_session,
        async_value: raw_async_id,
        mechanism: p11scope_ebpf_common::MECH_NONE,
        ..p11scope_ebpf_common::Event::default()
    };
    let line = crate::trace::format_line(&event, 0, "C_AsyncGetID", None);

    assert!(!line.contains(&format!("{raw_session:x}")));
    assert!(!line.contains(&format!("{raw_async_id:x}")));
    assert!(!line.contains(&raw_session.to_string()));
    assert!(!line.contains(&raw_async_id.to_string()));
}

/// Mutation caught: a caller can bind an owned generation capability to a
/// cgroup or a different PID before the load/mutation barrier.
#[test]
fn pause_capability_is_validated_into_one_private_full_key() {
    let capability = OwnedPauseGeneration {
        tgid: 42,
        generation: std::num::NonZeroU64::new(99).unwrap(),
    };
    assert!(pause_key_for(&Scope::Pid(41), Some(&capability)).is_err());
    let cgroup_dir = tempfile::tempdir().unwrap();
    let cgroup = crate::scope::cgroup(cgroup_dir.path()).unwrap();
    assert!(pause_key_for(&cgroup, Some(&capability)).is_err());
    assert!(pause_key_for(&Scope::System, Some(&capability)).is_err());

    let key = pause_key_for(&Scope::Pid(42), Some(&capability))
        .unwrap()
        .unwrap();
    assert_eq!(key.tgid, 42);
    assert_eq!(key.pad, 0);
    assert_eq!(key.generation_token, 99);
    assert!(pause_key_for(&Scope::Pid(42), None).unwrap().is_none());
}

/// A run-tree session binds its owned generation to the run
/// cgroup: the key names the owned child, proven by live
/// membership through the retained descriptor, never the path.
#[test]
fn pause_key_accepts_run_cgroup_naming_the_owned_child() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("cgroup.procs"), "4242\n").unwrap();
    let scope = crate::scope::cgroup(dir.path()).unwrap();
    let capability = OwnedPauseGeneration {
        tgid: 4242,
        generation: std::num::NonZeroU64::new(99).unwrap(),
    };
    let key = pause_key_for(&scope, Some(&capability)).unwrap().unwrap();
    assert_eq!(key.tgid, 4242);
    assert_eq!(key.pad, 0);
    assert_eq!(key.generation_token, 99);
}

/// A cgroup that does not hold the owned child binds no key, and
/// system scope still binds none: the refusal names the missing
/// membership instead of demanding PID scope.
#[test]
fn pause_key_refuses_cgroup_or_system_missing_the_owned_child() {
    let capability = OwnedPauseGeneration {
        tgid: 4242,
        generation: std::num::NonZeroU64::new(99).unwrap(),
    };
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("cgroup.procs"), "7\n").unwrap();
    let foreign = crate::scope::cgroup(dir.path()).unwrap();
    let error = format!(
        "{:#}",
        pause_key_for(&foreign, Some(&capability)).unwrap_err()
    );
    assert!(error.contains("not a member"), "{error}");
    let error = format!(
        "{:#}",
        pause_key_for(&Scope::System, Some(&capability)).unwrap_err()
    );
    assert!(error.contains("run-cgroup"), "{error}");
}

#[test]
fn scope_kind_reports_the_stable_json_label() {
    assert_eq!(Scope::Pid(7).kind(), "pid");
    let cgroup_dir = tempfile::tempdir().unwrap();
    let cgroup = crate::scope::cgroup(cgroup_dir.path()).unwrap();
    assert_eq!(cgroup.kind(), "cgroup");
    assert_eq!(Scope::System.kind(), "system");
}

/// RB-2 capacity contract: every exec and leader exit in a cgroup or
/// system scope costs one 920-byte record plus the 8-byte ring header,
/// and the compiled 2 MiB DISCOVERY ring holds about 2,260. A shared
/// scope loads a ring for at least 2,048; a named process keeps the
/// compiled ring. Ring sizes stay page-sized powers of two, which the
/// kernel requires.
#[test]
fn a_shared_scope_discovery_ring_holds_two_thousand_records() {
    let record = std::mem::size_of::<p11scope_ebpf_common::DiscoveryRecord>() + 8;
    let cgroup_dir = tempfile::tempdir().unwrap();
    let cgroup = crate::scope::cgroup(cgroup_dir.path()).unwrap();
    for scope in [cgroup, Scope::System] {
        let bytes = discovery_ring_bytes(&scope);
        assert!(
            bytes as usize / record >= 2048,
            "{}: {bytes} bytes hold {} records",
            scope.kind(),
            bytes as usize / record
        );
        assert!(bytes.is_power_of_two() && bytes >= 4096);
    }
    assert_eq!(
        discovery_ring_bytes(&Scope::Pid(7)),
        p11scope_ebpf_common::DISCOVERY_BYTES
    );
}

/// A named process loads the same 2 MiB DISCOVERY ring as a shared
/// scope: one 920-byte record plus the 8-byte ring header per exec or
/// leader exit, about 2,260 records, so pid scope gets the RB-2 margin
/// too. The small-ring feature build keeps its 4 KiB compiled ring.
#[cfg(not(p11scope_small_discovery_ring))]
#[test]
fn pid_scope_discovery_ring_is_two_mebibytes() {
    assert_eq!(discovery_ring_bytes(&Scope::Pid(7)), 2 * 1024 * 1024);
}

fn discovery_items(first: u64, count: u64) -> Vec<events::DiscoveryItem> {
    (first..first + count)
        .map(|ts| {
            let mut record: p11scope_ebpf_common::DiscoveryRecord = unsafe { std::mem::zeroed() };
            record.hook_ts_ns = ts;
            events::DiscoveryItem::Record(record)
        })
        .collect()
}

fn stamps(items: &[events::DiscoveryItem]) -> Vec<Option<u64>> {
    items
        .iter()
        .map(|item| match item {
            events::DiscoveryItem::Record(record) => Some(record.hook_ts_ns),
            events::DiscoveryItem::Malformed => None,
        })
        .collect()
}

/// RB-2 staging keeps ring order and drops nothing: it stages at most a
/// quantum per call, stops at the shared allowance leaving the rest in
/// the ring, and serves every staged item before anything newer.
#[test]
fn discovery_staging_keeps_ring_order_and_leaves_overflow_in_the_ring() {
    let mut ring: std::collections::VecDeque<_> = discovery_items(0, 10).into();
    ring.insert(3, events::DiscoveryItem::Malformed);
    let mut stage = DiscoveryStage::default();

    let outcome = stage.stage(4, DiscoveryStage::CAPACITY, || ring.pop_front());
    assert_eq!(outcome.staged, 4);
    assert!(!outcome.capacity_blocked);
    let outcome = stage.stage(100, DiscoveryStage::CAPACITY, || ring.pop_front());
    assert_eq!(outcome.staged, 7, "the ring ran dry");
    assert!(!outcome.capacity_blocked);
    let outcome = stage.stage(100, DiscoveryStage::CAPACITY, || ring.pop_front());
    assert_eq!(outcome.staged, 0);
    assert!(!outcome.capacity_blocked);
    let first = stage.pop().unwrap();
    let rest = stage.take();
    let mut all = vec![first];
    all.extend(rest);
    assert_eq!(
        stamps(&all),
        [
            Some(0),
            Some(1),
            Some(2),
            None,
            Some(3),
            Some(4),
            Some(5),
            Some(6),
            Some(7),
            Some(8),
            Some(9)
        ]
    );
    assert_eq!(stage.len(), 0);

    let mut ring: std::collections::VecDeque<_> =
        discovery_items(0, DiscoveryStage::CAPACITY as u64 + 5).into();
    let outcome = stage.stage(usize::MAX, DiscoveryStage::CAPACITY, || ring.pop_front());
    assert_eq!(outcome.staged, DiscoveryStage::CAPACITY);
    assert!(
        outcome.capacity_blocked,
        "the shared allowance stops the move, not the quantum"
    );
    assert_eq!(ring.len(), 5, "overflow waits in the ring, never dropped");
    let outcome = stage.stage(1, DiscoveryStage::CAPACITY, || ring.pop_front());
    assert_eq!(outcome.staged, 0, "a full FIFO stages nothing");
    assert!(outcome.capacity_blocked);
}

/// I2: the shared cap is enforced structurally by the FIFO, not by
/// caller quanta. No quantum stages past `shared_cap`, however large,
/// and the outcome says whether the allowance stopped the move.
#[test]
fn discovery_staging_enforces_the_shared_cap_structurally() {
    let mut ring: std::collections::VecDeque<_> = discovery_items(0, 100).into();
    let mut stage = DiscoveryStage::default();
    let outcome = stage.stage(usize::MAX, 10, || ring.pop_front());
    assert_eq!(outcome.staged, 10);
    assert!(outcome.capacity_blocked);
    assert_eq!(stage.len(), 10);
    assert_eq!(ring.len(), 90);
    // A zero share stages nothing and reports blocked, never empty.
    let outcome = stage.stage(usize::MAX, 0, || ring.pop_front());
    assert_eq!(outcome.staged, 0);
    assert!(outcome.capacity_blocked);
    assert_eq!(ring.len(), 90, "nothing was consumed from the ring");
    // Draining the FIFO frees the same share again.
    stage.pop();
    let outcome = stage.stage(usize::MAX, 10, || ring.pop_front());
    assert_eq!(outcome.staged, 1);
    assert!(outcome.capacity_blocked);
    assert_eq!(stage.len(), 10);
}

/// H5 storage: staging and readiness stop exactly at the shared
/// allowance. One mode stages the full share in a single quantum;
/// the twin repeats small quanta to the same boundary with malformed
/// items interleaved. The readiness predicate polls DISCOVERY only
/// while staged plus engine-held leaves room — a snapshot per call,
/// so a stale decision never changes under the waiter — with exact
/// boundary, overflow-safe arithmetic and honest null cases. The ring
/// cursor advances exactly per staged item, never past the stop.
#[test]
fn discovery_shared_capacity_gates_staging_and_readiness() {
    // Mode one: a single quantum fills the whole share exactly.
    let mut ring: std::collections::VecDeque<_> =
        discovery_items(0, DiscoveryStage::CAPACITY as u64 + 904).into();
    let mut stage = DiscoveryStage::default();
    let outcome = stage.stage(usize::MAX, DiscoveryStage::CAPACITY, || ring.pop_front());
    assert_eq!(outcome.staged, DiscoveryStage::CAPACITY);
    assert!(outcome.capacity_blocked);
    assert_eq!(ring.len(), 904, "overflow waits in the ring, never dropped");
    assert_eq!(stage.len(), DiscoveryStage::CAPACITY);
    // The boundary is exact, not off by one in either direction.
    let mut stage = DiscoveryStage::default();
    let mut ring: std::collections::VecDeque<_> = discovery_items(0, 100).into();
    let outcome = stage.stage(usize::MAX, 4_095, || ring.pop_front());
    assert_eq!((outcome.staged, outcome.capacity_blocked), (100, false));
    let mut stage = DiscoveryStage::default();
    let mut ring: std::collections::VecDeque<_> = discovery_items(0, 5_000).into();
    let outcome = stage.stage(usize::MAX, 4_095, || ring.pop_front());
    assert_eq!((outcome.staged, outcome.capacity_blocked), (4_095, true));
    assert_eq!(ring.len(), 905);

    // Twin: repeated small quanta reach the same boundary, malformed
    // items holding credits like records, order preserved.
    let mut items = discovery_items(0, 4_000);
    for at in [10, 1_000, 2_000, 3_000, 3_999] {
        items.insert(at, events::DiscoveryItem::Malformed);
    }
    let mut ring: std::collections::VecDeque<_> = items.into();
    ring.extend(discovery_items(4_000, 1_000));
    let mut stage = DiscoveryStage::default();
    let mut calls = 0u32;
    let mut total = 0usize;
    for _ in 0..17 {
        let outcome = stage.stage(256, DiscoveryStage::CAPACITY, || ring.pop_front());
        calls += 1;
        total += outcome.staged;
        if outcome.staged < 256 {
            assert!(
                outcome.capacity_blocked,
                "only the allowance shortens a quantum"
            );
        } else {
            assert!(!outcome.capacity_blocked);
        }
    }
    assert_eq!((calls, total), (17, DiscoveryStage::CAPACITY));
    assert_eq!(ring.len(), 909, "5,005 scripted minus 4,096 staged");
    let rest = stage.take();
    assert_eq!(rest.len(), DiscoveryStage::CAPACITY);
    let mut scripted = discovery_items(0, 4_000);
    for at in [10, 1_000, 2_000, 3_000, 3_999] {
        scripted.insert(at, events::DiscoveryItem::Malformed);
    }
    scripted.extend(discovery_items(4_000, 1_000));
    assert_eq!(
        stamps(&rest),
        stamps(&scripted[..DiscoveryStage::CAPACITY]),
        "repeated quanta preserve ring order with malformed inline"
    );

    // The ring cursor advances exactly per staged item: no lookahead
    // past the stop, even against an endless ring.
    let mut reads = 0usize;
    let mut stage = DiscoveryStage::default();
    let outcome = stage.stage(usize::MAX, 10, || {
        reads += 1;
        Some(events::DiscoveryItem::Malformed)
    });
    assert_eq!((outcome.staged, outcome.capacity_blocked), (10, true));
    assert_eq!(reads, 10, "the stop reads nothing past the share");

    // Readiness polls DISCOVERY only while staged plus engine-held
    // leaves room: exact boundary, overflow-safe.
    for (staged, held, poll) in [
        (0usize, 0usize, true),
        (4_095, 0, true),
        (4_096, 0, false),
        (4_000, 95, true),
        (4_000, 96, false),
        (0, 4_095, true),
        (0, 4_096, false),
        (100, usize::MAX, false),
        (usize::MAX, 0, false),
        (usize::MAX, usize::MAX, false),
    ] {
        assert_eq!(
            DiscoveryStage::poll_discovery(staged, held),
            poll,
            "staged={staged} held={held}"
        );
    }

    // Stale readiness is a snapshot: decisions flip only on fresh
    // calls as staging fills and draining frees the share.
    let mut ring: std::collections::VecDeque<_> = discovery_items(0, 4_200).into();
    let mut stage = DiscoveryStage::default();
    assert!(DiscoveryStage::poll_discovery(stage.len(), 0));
    let outcome = stage.stage(usize::MAX, DiscoveryStage::CAPACITY, || ring.pop_front());
    assert_eq!(outcome.staged, DiscoveryStage::CAPACITY);
    let stale = DiscoveryStage::poll_discovery(stage.len(), 0);
    assert!(!stale, "a full share stops the poll");
    stage.pop();
    assert!(
        DiscoveryStage::poll_discovery(stage.len(), 0),
        "one freed credit reopens the poll"
    );
    assert!(!stale, "the earlier decision is unchanged");

    // Null cases: an empty ring stages nothing without blocking, and a
    // null quantum is the caller's choice, never a capacity stop.
    let mut ring: std::collections::VecDeque<events::DiscoveryItem> =
        std::collections::VecDeque::new();
    let mut stage = DiscoveryStage::default();
    let outcome = stage.stage(100, DiscoveryStage::CAPACITY, || ring.pop_front());
    assert_eq!((outcome.staged, outcome.capacity_blocked), (0, false));
    let mut ring: std::collections::VecDeque<_> = discovery_items(0, 10).into();
    let outcome = stage.stage(0, DiscoveryStage::CAPACITY, || ring.pop_front());
    assert_eq!((outcome.staged, outcome.capacity_blocked), (0, false));
    assert_eq!(ring.len(), 10, "a null quantum reads nothing");
    let mut stage = DiscoveryStage::default();
    let mut ring: std::collections::VecDeque<_> = discovery_items(0, 4_100).into();
    stage.stage(usize::MAX, DiscoveryStage::CAPACITY, || ring.pop_front());
    let outcome = stage.stage(0, DiscoveryStage::CAPACITY, || ring.pop_front());
    assert_eq!(
        (outcome.staged, outcome.capacity_blocked),
        (0, false),
        "a null quantum reports the caller's choice even when full"
    );

    // Both production seams use the shared helpers: staging subtracts
    // the engine hold for its share, readiness polls through the
    // predicate. (Real-sessions seams; the behavior above pins them.)
    let source = crate::test_support::split_sources::read("src/attach.rs");
    assert!(
        source.contains("DiscoveryStage::CAPACITY.saturating_sub(engine_held)"),
        "staging sizes its share from the engine hold"
    );
    assert!(
        source.contains("DiscoveryStage::poll_discovery("),
        "readiness polls through the shared predicate"
    );
}

#[test]
fn counter_start_path_raises_nofile_before_first_link() {
    // Every Session start raises the soft FD limit before any link
    // exists. The counter path routes through this same chain (no
    // direct-preparation bypass), so the 1,026-FD first 512-endpoint
    // stage is covered. The soft-1024 privileged twin proves the raise
    // behaviorally; this pins the order in source.
    let source = crate::test_support::split_sources::read("src/attach.rs");
    let chain = source
        .split_once("    pub(super) fn start_with_selected(")
        .expect("start chain entry")
        .1
        .split_once("\n    }\n")
        .expect("start chain end")
        .0;
    let raise = chain.find("raise_nofile()").expect("raise site");
    let backend = chain.find("start_on_backend(").expect("backend start");
    assert!(
        raise < backend,
        "the soft-limit raise must precede backend start (first links)"
    );
}

/// Startup T1: the split marker names BPF load and the static attach
/// separately; counter sessions skip the static attach (`n/a`).
#[test]
fn startup_session_split_line_names_load_and_static_attach() {
    assert_eq!(
        Session::startup_session_split_line(Some(8000), Some(620)),
        "p11scope: timing: startup session_load=8000ms static_attach=620ms"
    );
    assert_eq!(
        Session::startup_session_split_line(Some(8000), None),
        "p11scope: timing: startup session_load=8000ms static_attach=n/a"
    );
    assert_eq!(
        Session::startup_session_split_line(None, None),
        "p11scope: timing: startup session_load=n/a static_attach=n/a"
    );
}

/// Startup T1: the backend start brackets BPF load and the static
/// attach with the split marker. Needs a live backend, so the
/// bracketing is pinned statically.
#[test]
fn start_on_backend_brackets_load_and_static_attach_with_a_marker() {
    let production = crate::test_support::split_sources::production("src/attach.rs");
    let body = production
        .split_once("    pub(super) fn start_on_backend(")
        .expect("start_on_backend exists")
        .1
        .split_once("pub(super) fn start_inner(")
        .expect("start_inner bounds the start path")
        .0;
    let markers = [
        "start_inner(",
        "attach_plan(",
        "startup_session_split_line(",
    ];
    let mut pos = 0;
    for marker in markers {
        let at = body[pos..]
            .find(marker)
            .unwrap_or_else(|| panic!("start_on_backend lacks {marker}"));
        pos += at + marker.len();
    }
}

#[test]
fn embedded_capture_adapter_symbol_match_is_exact() {
    let helper = "object_emit_get_attributes";
    for symbol in [
        "_RNvCscPIs3K62KxS_13p11scope_ebpf26object_emit_get_attributes",
        "_RNvCsburksC6UTXr_13p11scope_ebpf26object_emit_get_attributes",
        "_RNvC13p11scope_ebpf26object_emit_get_attributes",
    ] {
        assert!(super::embedded_adapter_symbol_matches(symbol, helper));
    }
    for symbol in [
        "_RNvXs1_NtNtNtCsoa9cz3JwRE_4core3ops8function5implsQNCNvCscPIs3K62KxS_13p11scope_ebpf26object_emit_get_attributes0INtB7_5FnMutTyEE8call_mutBR_",
        "_RNvCscPIs3K62KxS_13p11scope_ebpf26object_emit_get_attributes_suffix",
        "_RNvCscPIs3K62KxS_13p11scope_ebpf32prefixobject_emit_get_attributes",
        "_RNvCs_13p11scope_ebpf26object_emit_get_attributes",
        "_RNvCs!_13p11scope_ebpf26object_emit_get_attributes",
    ] {
        assert!(!super::embedded_adapter_symbol_matches(symbol, helper));
    }
    let misleading = "prefix13p11scope_ebpf26object_emit_get_attributes";
    assert!(!super::embedded_adapter_symbol_matches(
        &format!("_RNvCsa_13p11scope_ebpf{}{misleading}", misleading.len()),
        helper
    ));
}

#[test]
fn embedded_object_capture_probe_refuses_missing_ambiguous_and_half_wired() {
    fn refused(parsed: aya_obj::Object, reason: &str) {
        let error = std::panic::catch_unwind(|| super::embedded_object_capture_is_stubbed(parsed))
            .expect_err("mutated embedded object must be refused");
        let message = error
            .downcast_ref::<String>()
            .map(String::as_str)
            .or_else(|| error.downcast_ref::<&str>().copied())
            .unwrap_or("");
        assert!(message.contains(reason), "wrong refusal: {message}");
    }
    let parsed = aya_obj::Object::parse(crate::EBPF_OBJECT).unwrap();
    let emit = *parsed
        .functions
        .iter()
        .find(|(_, function)| {
            super::embedded_adapter_symbol_matches(&function.name, "object_emit_get_attributes")
        })
        .unwrap()
        .0;
    let reader = *parsed
        .functions
        .iter()
        .find(|(_, function)| function.name == "p11_request_cell")
        .unwrap()
        .0;
    let mut missing = parsed.clone();
    missing.functions.remove(&emit);
    refused(missing, "no exact return adapter");
    let mut misleading = parsed.clone();
    misleading
        .functions
        .get_mut(&emit)
        .unwrap()
        .name
        .push_str("_suffix");
    refused(misleading, "no exact return adapter");
    let mut duplicate = parsed.clone();
    let address = duplicate
        .functions
        .keys()
        .map(|(_, address)| *address)
        .max()
        .unwrap()
        + 8;
    let mut clone = duplicate.functions[&emit].clone();
    clone.name = "_RNvCsa_13p11scope_ebpf26object_emit_get_attributes".into();
    duplicate.functions.insert((emit.0, address), clone);
    refused(duplicate, "several exact return adapters");
    let mut missing = parsed.clone();
    missing.functions.remove(&reader);
    refused(missing, "lacks request reader");
    let mut wrong_btf = parsed.clone();
    wrong_btf
        .functions
        .get_mut(&reader)
        .unwrap()
        .func_info
        .func_info[0]
        .type_id = 0;
    refused(wrong_btf, "original BTF FUNC");
    let mut half_wired = parsed;
    let adapter = half_wired.functions.get_mut(&emit).unwrap();
    if cfg!(feature = "stub-object-attributes") {
        // Big-but-blind still disagrees with a stubbed entry.
        let instruction = *adapter.instructions.last().unwrap();
        adapter.instructions.resize(300, instruction);
    } else {
        // Blind the wired adapter: a lone exit reaches no reader, so
        // the small return side probes stubbed against a wired entry.
        let exit = *adapter.instructions.last().unwrap();
        adapter.instructions.clear();
        adapter.instructions.push(exit);
        adapter.func_info.func_info.truncate(1);
    }
    refused(half_wired, "half-wired embedded object");
}

#[test]
fn embedded_object_capture_entry_requires_real_calls() {
    let parsed = aya_obj::Object::parse(crate::EBPF_OBJECT).unwrap();
    let (entry, reader_id) = super::embedded_object_capture_entry(parsed);
    let captures = !cfg!(feature = "stub-object-attributes");
    assert_eq!(
        super::embedded_entry_reaches_reader(&entry, reader_id),
        captures
    );
    let mut unknown = entry.clone();
    let (at, instruction) = unknown
        .instructions
        .iter_mut()
        .enumerate()
        .find(|(_, instruction)| instruction.code == 0x85 && instruction.src_reg() == 1)
        .unwrap();
    instruction.imm = i32::try_from(entry.instructions.len() - at).unwrap();
    assert!(
        std::panic::catch_unwind(|| super::embedded_entry_reaches_reader(&unknown, reader_id))
            .is_err()
    );
    if captures {
        let target = entry
            .func_info
            .func_info
            .iter()
            .find(|info| info.type_id == reader_id)
            .expect("FULL entry must link the actual request reader")
            .insn_off as usize;
        let mut removed = entry;
        let mut changed = 0;
        for (at, instruction) in removed.instructions.iter_mut().enumerate() {
            if instruction.code == 0x85
                && instruction.src_reg() == 1
                && (at + 1).checked_add_signed(instruction.imm as isize) == Some(target)
            {
                instruction.code = 0xb7;
                instruction.set_src_reg(0);
                instruction.imm = 0;
                changed += 1;
            }
        }
        assert!(changed > 0, "actual reader call mutation must be nonzero");
        assert!(
            !super::embedded_entry_reaches_reader(&removed, reader_id),
            "retained reader body/BTF alone cannot prove capture"
        );
    }
}

/// Forced-refusal / no-spurious-degrade control: the status a session
/// reports over its setup-checked flavor agrees with the embedded
/// bytes' probed flavor, in every build. (The wiring pin beside this
/// proves the method reads the stored flavor.) A stubbed build that
/// claimed available — or a FULL build that claimed unavailable —
/// fails here.
#[test]
fn session_object_capture_status_matches_bytes() {
    let checked = super::checked_embedded_flavor().expect("bytes agree with the build");
    let status = crate::render::ObjectCaptureEvidence::for_build(checked.stubbed);
    assert_eq!(status.available, !super::embedded_object_is_stubbed());
    if status.available {
        assert_eq!(status.reason, None);
    } else {
        assert_eq!(status.reason, Some("not_enabled"));
    }
}

/// P0-only ship vehicle: the embedded Detailed object carries
/// stubbed attribute capture exactly when the `stub-object-attributes`
/// feature built it. Both directions: a silent unwire fails featured
/// builds, a silent stub fails default builds. The live load test
/// proves the stubbed bytes load where FULL is refused.
#[test]
fn embedded_object_stub_matches_feature() {
    assert_eq!(
        super::embedded_object_is_stubbed(),
        cfg!(feature = "stub-object-attributes"),
        "embedded Detailed bytes must follow the stub feature"
    );
}

/// Production probe, positive control: the real embedded bytes report
/// this build's flavor in every flavor (FULL default, P0, unsafe).
#[test]
fn production_probe_matches_embedded_bytes_in_this_build() {
    let flavor = super::embedded_flavor_from_bytes(crate::EBPF_OBJECT)
        .expect("embedded Detailed bytes must probe");
    assert_eq!(
        flavor.stubbed,
        cfg!(feature = "stub-object-attributes"),
        "probed stub flavor must match the build feature"
    );
    assert_eq!(
        flavor.unsafe_present,
        cfg!(feature = "unsafe-unvalidated-metadata"),
        "probed unsafe presence must match the build feature"
    );
}

/// Production stub rule agrees with the exact-symbol test probe on the
/// real bytes, in every flavor.
#[test]
fn production_stub_probe_matches_test_probe_on_embedded_bytes() {
    let parsed = aya_obj::Object::parse(crate::EBPF_OBJECT).unwrap();
    assert_eq!(
        super::probed_capture_is_stubbed(parsed),
        Ok(super::embedded_object_is_stubbed())
    );
}

/// Production probe, negative byte control: garbage bytes are a probe
/// error, never a flavor. Fails while the probe returns the feature.
#[test]
fn production_probe_rejects_garbage_bytes() {
    let error = super::embedded_flavor_from_bytes(b"not an ELF object")
        .expect_err("garbage bytes must not probe as any flavor");
    assert!(
        error.reason().contains("does not parse"),
        "{}",
        error.reason()
    );
}

/// Production stub core, negative controls: missing, ambiguous and
/// half-wired evidence are errors, never a flavor and never a panic.
/// Mirrors the test-probe refusal matrix; fails while the core
/// returns the build feature.
#[test]
fn production_stub_core_refuses_missing_ambiguous_and_half_wired() {
    fn refused(parsed: aya_obj::Object, reason: &str) {
        let error = super::probed_capture_is_stubbed(parsed)
            .expect_err("mutated embedded object must be refused");
        assert!(
            error.reason().contains(reason),
            "wrong refusal: {}",
            error.reason()
        );
    }
    let parsed = aya_obj::Object::parse(crate::EBPF_OBJECT).unwrap();
    let emit = *parsed
        .functions
        .iter()
        .find(|(_, function)| {
            super::embedded_adapter_symbol_matches(&function.name, "object_emit_get_attributes")
        })
        .unwrap()
        .0;
    let reader = *parsed
        .functions
        .iter()
        .find(|(_, function)| function.name == "p11_request_cell")
        .unwrap()
        .0;
    let mut missing = parsed.clone();
    missing.functions.remove(&emit);
    refused(missing, "no exact return adapter");
    let mut misleading = parsed.clone();
    misleading
        .functions
        .get_mut(&emit)
        .unwrap()
        .name
        .push_str("_suffix");
    refused(misleading, "no exact return adapter");
    let mut duplicate = parsed.clone();
    let address = duplicate
        .functions
        .keys()
        .map(|(_, address)| *address)
        .max()
        .unwrap()
        + 8;
    let mut clone = duplicate.functions[&emit].clone();
    clone.name = "_RNvCsa_13p11scope_ebpf26object_emit_get_attributes".into();
    duplicate.functions.insert((emit.0, address), clone);
    refused(duplicate, "several exact return adapters");
    let mut missing = parsed.clone();
    missing.functions.remove(&reader);
    refused(missing, "lacks request reader");
    let mut wrong_btf = parsed.clone();
    wrong_btf
        .functions
        .get_mut(&reader)
        .unwrap()
        .func_info
        .func_info[0]
        .type_id = 0;
    refused(wrong_btf, "original BTF FUNC");
    let mut half_wired = parsed;
    let adapter = half_wired.functions.get_mut(&emit).unwrap();
    if cfg!(feature = "stub-object-attributes") {
        // Big-but-blind still disagrees with a stubbed entry.
        let instruction = *adapter.instructions.last().unwrap();
        adapter.instructions.resize(300, instruction);
    } else {
        // Blind the wired adapter: a lone exit reaches no reader, so
        // the small return side probes stubbed against a wired entry.
        let exit = *adapter.instructions.last().unwrap();
        adapter.instructions.clear();
        adapter.instructions.push(exit);
        adapter.func_info.func_info.truncate(1);
    }
    refused(half_wired, "half-wired embedded object");
}

/// Production unsafe probe, positive control: the real bytes report
/// unsafe-decoder presence matching the build feature, in every flavor.
#[test]
fn production_unsafe_probe_matches_feature_in_this_build() {
    let parsed = aya_obj::Object::parse(crate::EBPF_OBJECT).unwrap();
    assert_eq!(
        super::probed_unsafe_is_present(&parsed),
        Ok(cfg!(feature = "unsafe-unvalidated-metadata"))
    );
}

/// Production unsafe probe reads the bytes, not the feature: planting
/// every unsafe marker into default bytes reports present; stripping
/// every marker from unsafe bytes reports absent. Fails while the
/// probe returns the build feature.
#[test]
fn production_unsafe_probe_reads_bytes_not_feature() {
    let mut parsed = aya_obj::Object::parse(crate::EBPF_OBJECT).unwrap();
    if cfg!(feature = "unsafe-unvalidated-metadata") {
        for name in super::UNSAFE_PROGRAMS {
            assert!(
                parsed.programs.remove(name).is_some(),
                "unsafe bytes lack {name}"
            );
        }
        for (name, _) in super::FEATURE_POLICY_MAPS {
            assert!(
                parsed.maps.remove(name).is_some(),
                "unsafe bytes lack {name}"
            );
        }
        assert_eq!(super::probed_unsafe_is_present(&parsed), Ok(false));
    } else {
        let program = parsed
            .programs
            .values()
            .next()
            .expect("detailed bytes carry programs")
            .clone();
        for name in super::UNSAFE_PROGRAMS {
            assert!(
                !parsed.programs.contains_key(name),
                "default bytes carry {name}"
            );
            parsed.programs.insert(name.to_string(), program.clone());
        }
        let map = parsed
            .maps
            .values()
            .next()
            .expect("detailed bytes carry maps")
            .clone();
        for (name, _) in super::FEATURE_POLICY_MAPS {
            assert!(
                !parsed.maps.contains_key(name),
                "default bytes carry {name}"
            );
            parsed.maps.insert(name.to_string(), map.clone());
        }
        assert_eq!(super::probed_unsafe_is_present(&parsed), Ok(true));
    }
}

/// Production unsafe probe, half-wired control: a single planted
/// marker in default bytes (or a single stripped marker in unsafe
/// bytes) is an error, never a flavor.
#[test]
fn production_unsafe_probe_refuses_half_wired() {
    let mut parsed = aya_obj::Object::parse(crate::EBPF_OBJECT).unwrap();
    if cfg!(feature = "unsafe-unvalidated-metadata") {
        parsed.programs.remove(super::UNSAFE_PROGRAMS[0]);
    } else {
        let program = parsed
            .programs
            .values()
            .next()
            .expect("detailed bytes carry programs")
            .clone();
        parsed
            .programs
            .insert(super::UNSAFE_PROGRAMS[0].to_string(), program);
    }
    let error = super::probed_unsafe_is_present(&parsed)
        .expect_err("half-wired unsafe evidence must be refused");
    assert!(error.reason().contains("half-wired"), "{}", error.reason());
}

/// The flavor check accepts agreeing bytes in every flavor.
#[test]
fn flavor_check_accepts_agreeing_bytes() {
    let probed = super::EmbeddedFlavor {
        stubbed: cfg!(feature = "stub-object-attributes"),
        unsafe_present: cfg!(feature = "unsafe-unvalidated-metadata"),
    };
    assert_eq!(super::check_flavor_against_build(probed).unwrap(), probed);
}

/// The Detailed-shaped byte probe does NOT apply to counter bank
/// objects (they carry no return adapter): this pins why counter
/// sessions need their own flavor check. What that check consumes —
/// unsafe-decoder absence from the parsed object — holds on every
/// embedded bank object. Omitted-object builds (SMALL) carry
/// empty statics and skip.
#[test]
fn counter_objects_lack_the_detailed_flavor_adapter() {
    if env!("P11SCOPE_COUNTER_OBJECTS_ENABLED") != "1" {
        assert_eq!(env!("P11SCOPE_COUNTER_OBJECTS_OUTPUTS"), "");
        return;
    }
    for mode in [
        p11scope_ebpf_common::CounterMode::Counts,
        p11scope_ebpf_common::CounterMode::Timestamps,
        p11scope_ebpf_common::CounterMode::Latency,
    ] {
        let bytes = super::counter_banks::counter_object_for_mode(mode);
        let error = super::embedded_flavor_from_bytes(bytes)
            .expect_err("counter bytes must not take the Detailed probe");
        assert!(
            error.reason().contains("no exact return adapter"),
            "{mode:?}: {}",
            error.reason()
        );
        let parsed = aya_obj::Object::parse(bytes).expect("counter bytes parse");
        assert!(
            !super::probed_unsafe_is_present(&parsed).unwrap(),
            "{mode:?}"
        );
    }
}

/// The counter flavor check accepts every embedded bank object: FULL
/// without unsafe decoders on every build (counter flavors never take
/// the stub or unsafe features). Omitted-object builds skip.
#[test]
fn counter_flavor_accepts_embedded_bank_objects() {
    if env!("P11SCOPE_COUNTER_OBJECTS_ENABLED") != "1" {
        assert_eq!(env!("P11SCOPE_COUNTER_OBJECTS_OUTPUTS"), "");
        return;
    }
    for mode in [
        p11scope_ebpf_common::CounterMode::Counts,
        p11scope_ebpf_common::CounterMode::Timestamps,
        p11scope_ebpf_common::CounterMode::Latency,
    ] {
        let flavor = super::checked_counter_flavor(
            mode,
            super::counter_banks::counter_object_for_mode(mode),
        )
        .unwrap();
        assert_eq!(
            flavor,
            super::EmbeddedFlavor {
                stubbed: false,
                unsafe_present: false,
            },
            "{mode:?}"
        );
    }
}

/// Unparseable bytes refuse naming the mode and the reason.
#[test]
fn counter_flavor_refuses_unparseable_bytes() {
    for mode in [
        p11scope_ebpf_common::CounterMode::Counts,
        p11scope_ebpf_common::CounterMode::Timestamps,
        p11scope_ebpf_common::CounterMode::Latency,
    ] {
        let error = super::checked_counter_flavor(mode, b"not an ELF object").unwrap_err();
        let text = format!("{error:#}");
        assert!(
            text.contains(&format!("--counter-mode {}", mode.name())),
            "{text}"
        );
        assert!(
            text.contains("cannot determine counter BPF object flavor"),
            "{text}"
        );
        assert!(text.contains("stale or mismatched"), "{text}");
    }
}

/// The parsed-object mapping: unsafe-absent yields the FULL counter
/// flavor; unsafe-present refuses as a mismatch; half-wired evidence
/// refuses as cannot-determine. Each names the mode.
#[test]
fn counter_flavor_maps_parsed_unsafe_evidence() {
    if env!("P11SCOPE_COUNTER_OBJECTS_ENABLED") != "1" {
        assert_eq!(env!("P11SCOPE_COUNTER_OBJECTS_OUTPUTS"), "");
        return;
    }
    let mode = p11scope_ebpf_common::CounterMode::Counts;
    let bytes = super::counter_banks::counter_object_for_mode(mode);
    let parsed = aya_obj::Object::parse(bytes).expect("counter bytes parse");
    assert_eq!(
        super::counter_flavor_from_parsed(mode, &parsed).unwrap(),
        super::EmbeddedFlavor {
            stubbed: false,
            unsafe_present: false,
        }
    );
    // Half-wired: one planted marker refuses as cannot-determine.
    let mut half = aya_obj::Object::parse(bytes).expect("counter bytes parse");
    let program = half
        .programs
        .values()
        .next()
        .expect("counter bytes carry programs")
        .clone();
    half.programs
        .insert(super::UNSAFE_PROGRAMS[0].to_string(), program);
    let error = super::counter_flavor_from_parsed(mode, &half).unwrap_err();
    let text = format!("{error:#}");
    assert!(
        text.contains(&format!("--counter-mode {}", mode.name())),
        "{text}"
    );
    assert!(
        text.contains("cannot determine counter BPF object flavor"),
        "{text}"
    );
    assert!(text.contains("half-wired"), "{text}");
    // Present: every marker planted refuses as a mismatch.
    let mut present = aya_obj::Object::parse(bytes).expect("counter bytes parse");
    let program = present
        .programs
        .values()
        .next()
        .expect("counter bytes carry programs")
        .clone();
    for name in super::UNSAFE_PROGRAMS {
        assert!(
            !present.programs.contains_key(name),
            "counter bytes carry {name}"
        );
        present.programs.insert(name.to_string(), program.clone());
    }
    let map = present
        .maps
        .values()
        .next()
        .expect("counter bytes carry maps")
        .clone();
    for (name, _) in super::FEATURE_POLICY_MAPS {
        assert!(
            !present.maps.contains_key(name),
            "counter bytes carry {name}"
        );
        present.maps.insert(name.to_string(), map.clone());
    }
    let error = super::counter_flavor_from_parsed(mode, &present).unwrap_err();
    let text = format!("{error:#}");
    assert!(
        text.contains(&format!("--counter-mode {}", mode.name())),
        "{text}"
    );
    assert!(
        text.contains("counter BPF object flavor mismatch"),
        "{text}"
    );
    assert!(text.contains("unsafe-unvalidated-metadata"), "{text}");
}

/// Real unsafe-present evidence refuses as a mismatch: in an
/// unsafe-compiled build the Detailed bytes carry every unsafe
/// marker, so they must fail the counter check. Unsafe lane only.
#[cfg(feature = "unsafe-unvalidated-metadata")]
#[test]
fn counter_flavor_refuses_unsafe_present_bytes() {
    let mode = p11scope_ebpf_common::CounterMode::Latency;
    let error = super::checked_counter_flavor(mode, crate::EBPF_OBJECT).unwrap_err();
    let text = format!("{error:#}");
    assert!(
        text.contains(&format!("--counter-mode {}", mode.name())),
        "{text}"
    );
    assert!(
        text.contains("counter BPF object flavor mismatch"),
        "{text}"
    );
}

/// A stubbed parse in a wired build (or the reverse) refuses with one
/// plain message naming both values.
#[test]
fn flavor_check_refuses_stub_mismatch() {
    let probed = super::EmbeddedFlavor {
        stubbed: !cfg!(feature = "stub-object-attributes"),
        unsafe_present: cfg!(feature = "unsafe-unvalidated-metadata"),
    };
    let error = super::check_flavor_against_build(probed).unwrap_err();
    let message = format!("{error:#}");
    assert!(message.contains("stale or mismatched"), "{message}");
    assert!(message.contains("FULL"), "{message}");
    assert!(message.contains("P0"), "{message}");
}

/// An unsafe-presence disagreement refuses naming both values.
#[test]
fn flavor_check_refuses_unsafe_mismatch() {
    let probed = super::EmbeddedFlavor {
        stubbed: cfg!(feature = "stub-object-attributes"),
        unsafe_present: !cfg!(feature = "unsafe-unvalidated-metadata"),
    };
    let error = super::check_flavor_against_build(probed).unwrap_err();
    let message = format!("{error:#}");
    assert!(message.contains("stale or mismatched"), "{message}");
    assert!(message.contains("unsafe-unvalidated-metadata"), "{message}");
    if cfg!(feature = "unsafe-unvalidated-metadata") {
        assert!(message.contains("lack"), "{message}");
    } else {
        assert!(message.contains("contain"), "{message}");
    }
}

/// The checked flavor honors a planted mismatch with the refusal
/// message, and agreeing bytes pass through.
#[test]
fn checked_flavor_honors_planted_mismatch() {
    let planted = super::EmbeddedFlavor {
        stubbed: !cfg!(feature = "stub-object-attributes"),
        unsafe_present: cfg!(feature = "unsafe-unvalidated-metadata"),
    };
    let _guard = super::hold_embedded_flavor_for_test(Ok(planted));
    let error = super::checked_embedded_flavor().unwrap_err();
    assert!(
        format!("{error:#}").contains("stale or mismatched"),
        "{error:#}"
    );
}

/// The test seam plants a flavor for the guard's lifetime and clears
/// it on drop, so ordinary reads see real bytes again.
#[test]
fn flavor_override_holds_planted_value_until_drop() {
    let planted = super::EmbeddedFlavor {
        stubbed: true,
        unsafe_present: true,
    };
    {
        let _guard = super::hold_embedded_flavor_for_test(Ok(planted));
        assert_eq!(super::embedded_flavor().unwrap(), planted);
        assert_eq!(super::embedded_flavor().unwrap(), planted);
    }
    assert_eq!(
        super::embedded_flavor().unwrap().stubbed,
        super::embedded_flavor_from_bytes(crate::EBPF_OBJECT)
            .unwrap()
            .stubbed
    );
}

/// A planted stub mismatch refuses capture setup before any attach:
/// `diagnostic` fails with the mismatch message without loading BPF,
/// so this passes unprivileged. Fails while setup derives the flavor
/// from the feature.
#[test]
fn mismatched_flavor_refuses_setup_before_attach() {
    let planted = super::EmbeddedFlavor {
        stubbed: !cfg!(feature = "stub-object-attributes"),
        unsafe_present: cfg!(feature = "unsafe-unvalidated-metadata"),
    };
    let _guard = super::hold_embedded_flavor_for_test(Ok(planted));
    let error = super::Session::diagnostic()
        .err()
        .expect("mismatched flavor must refuse setup");
    let message = format!("{error:#}");
    assert!(message.contains("stale or mismatched"), "{message}");
    assert!(message.contains("FULL"), "{message}");
    assert!(message.contains("P0"), "{message}");
}

/// Undeterminable bytes refuse setup the same way, with the probe
/// reason attached. Fails while setup ignores the probe.
#[test]
fn undeterminable_flavor_refuses_setup_before_attach() {
    let _guard = super::hold_embedded_flavor_for_test(Err(super::FlavorProbeError::new(
        "no exact return adapter",
    )));
    let error = super::Session::diagnostic()
        .err()
        .expect("undeterminable flavor must refuse setup");
    let message = format!("{error:#}");
    assert!(
        message.contains("cannot determine embedded BPF object flavor"),
        "{message}"
    );
    assert!(message.contains("no exact return adapter"), "{message}");
}

/// Extract one top-level function body from this file's source for the
/// wiring pins below (the uretprobe loader-contract shape).
fn pin_body<'a>(
    source: &'a str,
    signature: &str,
    end: &str,
) -> std::result::Result<&'a str, String> {
    source
        .split_once(signature)
        .ok_or_else(|| format!("{signature} not found"))?
        .1
        .split_once(end)
        .map(|(body, _)| body)
        .ok_or_else(|| format!("{signature} body end not found"))
}

/// The planted-flavor seam is per thread: the holder's own thread reads
/// the planted value while a sibling thread keeps reading the real
/// bytes, so planting tests never leak a mismatch into tests running
/// beside them. Fails while the hook is process-global.
#[test]
fn flavor_override_stays_on_the_planting_thread() {
    let bytes = super::embedded_flavor_from_bytes(crate::EBPF_OBJECT)
        .expect("embedded Detailed bytes must probe");
    let planted = super::EmbeddedFlavor {
        stubbed: !bytes.stubbed,
        unsafe_present: !bytes.unsafe_present,
    };
    let _guard = super::hold_embedded_flavor_for_test(Ok(planted));
    assert_eq!(
        super::embedded_flavor().expect("own thread reads the planted value"),
        planted
    );
    let seen = std::thread::spawn(|| super::embedded_flavor().expect("sibling reads bytes"))
        .join()
        .expect("sibling thread joins");
    assert_eq!(
        seen, bytes,
        "a sibling thread must see bytes, not the plant"
    );
}

/// The cache initializer is pinned to the object bytes: `embedded_flavor`
/// must initialize from `embedded_flavor_from_bytes(crate::EBPF_OBJECT)`,
/// and no step of the probe path may read the Cargo features. A normal
/// test build cannot hold mismatched bytes, so the planted twins cannot
/// tell a feature-reading initializer apart; this pin can. Non-vacuity:
/// the feature-reading mutant fails below on the mutated source, and in
/// the mutant build log with the test hook kept.
#[test]
fn embedded_flavor_cache_initializes_from_object_bytes() {
    fn contract(source: &str) -> std::result::Result<(), String> {
        let flavor = pin_body(source, "pub(crate) fn embedded_flavor()", "\n}\n")?;
        if !flavor.contains("embedded_flavor_from_bytes(crate::EBPF_OBJECT)") {
            return Err("embedded_flavor must initialize from the object bytes".to_string());
        }
        for signature in [
            "pub(crate) fn embedded_flavor()",
            "pub(crate) fn embedded_flavor_from_bytes(",
            "fn probed_capture_entry(",
            "fn probed_capture_return(",
            "fn probed_entry_reaches_reader(",
            "fn probed_capture_is_stubbed(",
            "fn probed_unsafe_is_present(",
        ] {
            let probed = pin_body(source, signature, "\n}\n")?;
            if probed.contains("cfg!(feature") {
                return Err(format!("{signature} must probe bytes, not features"));
            }
        }
        Ok(())
    }

    let source = crate::test_support::split_sources::read("src/attach.rs");
    contract(source).unwrap();
    let mutant = source.replacen(
            ".get_or_init(|| embedded_flavor_from_bytes(crate::EBPF_OBJECT))",
            ".get_or_init(|| Ok(super::EmbeddedFlavor { stubbed: cfg!(feature = \"stub-object-attributes\"), unsafe_present: cfg!(feature = \"unsafe-unvalidated-metadata\") }))",
            1,
        );
    assert_ne!(mutant, source, "the mutant changes the initializer");
    assert!(contract(&mutant).is_err());
}

/// Attach grouping and output evidence read the flavor the session was
/// set up with, never a re-read of the global cache: the three grouping
/// bodies pass the stored flavor and the evidence method reads it, with
/// no silent fallback. Fails while any site re-reads the cache.
#[test]
fn session_flavor_feeds_grouping_and_evidence() {
    fn contract(source: &str) -> std::result::Result<(), String> {
        // Methods close indented, so each window ends at the next
        // method's signature instead of a column-zero brace. The
        // boundary proof keeps the end honest: the window must
        // not reach the follower's own signature.
        for (signature, end, follower) in [
            (
                "pub(crate) fn attach_targets(",
                "pub fn downgrade_in_place(",
                "pub fn downgrade_in_place(",
            ),
            (
                "fn attach_targets_multi(",
                "pub(super) fn admit_dynamic(",
                "pub(super) fn admit_dynamic(",
            ),
            (
                "fn rebuild_affected_groups(",
                "pub fn detach_producers(",
                "pub fn detach_producers(",
            ),
        ] {
            let grouped = pin_body(source, signature, end)?;
            if grouped.contains(follower) {
                return Err(format!("{signature} window must end before {follower}"));
            }
            if !grouped.contains("self.embedded_flavor.unsafe_present") {
                return Err(format!("{signature} must pass the session's flavor"));
            }
            if grouped.contains("probed_unsafe_for_grouping")
                || grouped.contains("embedded_flavor()")
            {
                return Err(format!("{signature} must not re-read the global cache"));
            }
        }
        let evidence = pin_body(
            source,
            "pub(crate) fn object_capture_evidence(",
            "pub(crate) fn scope_filter(",
        )?;
        if !evidence.contains("self.embedded_flavor.stubbed") {
            return Err("output evidence must read the session's flavor".to_string());
        }
        if evidence.contains("embedded_flavor()") || evidence.contains("unwrap_or") {
            return Err("output evidence must have no silent fallback".to_string());
        }
        Ok(())
    }

    let source = crate::test_support::split_sources::read("src/attach.rs");
    contract(source).unwrap();
    let mutant = source.replacen(
        "self.embedded_flavor.unsafe_present",
        "probed_unsafe_for_grouping()",
        1,
    );
    assert_ne!(mutant, source, "the mutant reverts one grouping site");
    assert!(contract(&mutant).is_err());
    // Non-vacuity per window: moving a grouping window's flavor
    // lines into the following item must break that window's
    // contract. The paste site is a fixed source location
    // (inside the follower's body, found by the follower's own
    // signature over the whole source), deliberately never
    // derived from the end sentinel under test. One planted
    // move per window.
    for (open, close, follower) in [
        (
            "pub(crate) fn attach_targets(",
            "pub fn downgrade_in_place(",
            "pub fn downgrade_in_place(",
        ),
        (
            "fn attach_targets_multi(",
            "pub(super) fn admit_dynamic(",
            "pub(super) fn admit_dynamic(",
        ),
        (
            "fn rebuild_affected_groups(",
            "pub fn detach_producers(",
            "pub fn detach_producers(",
        ),
    ] {
        let start = source.find(open).unwrap();
        let end = start + source[start..].find(close).unwrap();
        let window = &source[start..end];
        let marker = "self.embedded_flavor.unsafe_present";
        let follower_at = source.find(follower).unwrap();
        assert!(
            follower_at >= end,
            "the {open:?} paste site must sit at or past the window end"
        );
        let paste = source[follower_at..].find('{').unwrap() + follower_at + 1;
        let moved: Vec<&str> = window.lines().filter(|l| l.contains(marker)).collect();
        assert!(!moved.is_empty(), "flavor present in the {open:?} window");
        let kept: Vec<&str> = window.lines().filter(|l| !l.contains(marker)).collect();
        let mut moved_source = String::new();
        moved_source.push_str(&source[..start]);
        moved_source.push_str(&kept.join("\n"));
        moved_source.push_str(&source[end..paste]);
        moved_source.push_str(&moved.join("\n"));
        moved_source.push('\n');
        moved_source.push_str(&source[paste..]);
        assert!(
            contract(&moved_source).is_err(),
            "a flavor moved into the follower must break the window"
        );
    }
}

/// The entry lookup refuses a detached entry key instead of panicking:
/// the program's key need not be in the function map. Fails (panics at
/// the index) while the lookup indexes the map.
#[test]
fn probed_entry_lookup_refuses_a_detached_entry_key() {
    let mut parsed = aya_obj::Object::parse(crate::EBPF_OBJECT).unwrap();
    let key = parsed
        .programs
        .get("p11_entry")
        .expect("embedded Detailed object lacks entry")
        .function_key();
    let entry = parsed
        .functions
        .remove(&key)
        .expect("embedded entry function present");
    let address = parsed
        .functions
        .keys()
        .map(|(_, address)| *address)
        .max()
        .unwrap()
        + 8;
    parsed.functions.insert((key.0, address), entry);
    let error = super::probed_capture_entry(parsed)
        .expect_err("a detached entry key must refuse, not panic");
    assert!(
        error.reason().contains("ambiguous embedded entry function"),
        "{}",
        error.reason()
    );
}

/// The stub rule has one copy: the exact-symbol test helpers delegate to
/// the production probe, so the two cannot drift. (The agreement test
/// beside them keeps pinning the wiring.) Fails while the helpers carry
/// their own duplicated rule.
#[test]
fn stub_rule_tests_use_the_production_probe() {
    fn contract(source: &str) -> std::result::Result<(), String> {
        for (helper, production) in [
            ("fn embedded_object_capture_entry(", "probed_capture_entry("),
            (
                "fn embedded_entry_reaches_reader(",
                "probed_entry_reaches_reader(",
            ),
            (
                "fn embedded_object_capture_is_stubbed(",
                "probed_capture_is_stubbed(",
            ),
        ] {
            let delegated = pin_body(source, helper, "\n}\n")?;
            if !(delegated.contains(production) && delegated.contains(".expect(")) {
                return Err(format!("{helper} must delegate to {production}"));
            }
        }
        Ok(())
    }

    let source = crate::test_support::split_sources::read("src/attach.rs");
    contract(source).unwrap();
    let mutant = source.replacen(
        "probed_capture_is_stubbed(parsed)",
        "duplicated_stub_logic(parsed)",
        1,
    );
    assert_ne!(mutant, source, "the mutant reverts one helper");
    assert!(contract(&mutant).is_err());
}

/// Every flavor-mismatch refusal names the operator's fix: a clean
/// rebuild. Both `check_flavor_against_build` directions and the
/// undeterminable wrap carry the hint. Fails while the suffix names no fix.
#[test]
fn flavor_mismatch_names_a_rebuild() {
    for probed in [
        super::EmbeddedFlavor {
            stubbed: !cfg!(feature = "stub-object-attributes"),
            unsafe_present: cfg!(feature = "unsafe-unvalidated-metadata"),
        },
        super::EmbeddedFlavor {
            stubbed: cfg!(feature = "stub-object-attributes"),
            unsafe_present: !cfg!(feature = "unsafe-unvalidated-metadata"),
        },
    ] {
        let error = super::check_flavor_against_build(probed).unwrap_err();
        let message = format!("{error:#}");
        assert!(message.contains("stale or mismatched"), "{message}");
        assert!(
            message.contains("rebuild p11scope from a clean target directory"),
            "{message}"
        );
    }
    let _guard = super::hold_embedded_flavor_for_test(Err(super::FlavorProbeError::new(
        "test probe reason",
    )));
    let error = super::checked_embedded_flavor().unwrap_err();
    let message = format!("{error:#}");
    assert!(
        message.contains("cannot determine embedded BPF object flavor"),
        "{message}"
    );
    assert!(
        message.contains("rebuild p11scope from a clean target directory"),
        "{message}"
    );
}

/// The half-wired stub refusal is plain operator text, not reader/emit
/// jargon. (The rebuild hint rides the shared mismatch suffix pinned
/// beside this.) Fails while the reason names internals.
#[test]
fn half_wired_stub_refusal_is_plain_operator_text() {
    let parsed = aya_obj::Object::parse(crate::EBPF_OBJECT).unwrap();
    let emit = *parsed
        .functions
        .iter()
        .find(|(_, function)| {
            super::embedded_adapter_symbol_matches(&function.name, "object_emit_get_attributes")
        })
        .unwrap()
        .0;
    let mut half_wired = parsed;
    let body = &mut half_wired.functions.get_mut(&emit).unwrap().instructions;
    let instruction = *body.last().unwrap();
    body.resize(
        if cfg!(feature = "stub-object-attributes") {
            300
        } else {
            49
        },
        instruction,
    );
    let error = super::probed_capture_is_stubbed(half_wired).expect_err("half-wired must refuse");
    let reason = error.reason();
    assert!(reason.contains("half-wired"), "{reason}");
    assert!(!reason.contains("entry reader"), "{reason}");
    assert!(!reason.contains("emit "), "{reason}");
}

/// Load-refusal detector matrix: the E2BIG budget errno classifies;
/// every other errno here — and a missing errno — stays a loud
/// unrelated failure. The ENOSPC log-exhaustion twin lives beside
/// this.
#[test]
fn verifier_budget_errno_matrix() {
    assert!(super::is_verifier_budget_errno(Some(libc::E2BIG)));
    for errno in [
        libc::EINVAL,
        libc::EACCES,
        libc::EPERM,
        libc::ENOMEM,
        libc::EFAULT,
    ] {
        assert!(
            !super::is_verifier_budget_errno(Some(errno)),
            "errno {errno} must not classify as a budget refusal"
        );
    }
    assert!(!super::is_verifier_budget_errno(None));
}

/// Errno split: ENOSPC (log exhaustion) is NOT the verifier-budget
/// errno — the counter mapping rewrites E2BIG alone — it classifies
/// as a budget refusal only at the attach/doctor seam
/// (`is_verifier_budget_refusal`). Genuine non-budget errnos —
/// including EAGAIN — stay out everywhere.
#[test]
fn verifier_budget_errno_excludes_log_exhaustion() {
    assert!(!super::is_verifier_budget_errno(Some(libc::ENOSPC)));
    for errno in [
        libc::EINVAL,
        libc::EACCES,
        libc::EPERM,
        libc::ENOMEM,
        libc::EFAULT,
        libc::EAGAIN,
    ] {
        assert!(
            !super::is_verifier_budget_errno(Some(errno)),
            "errno {errno} must not classify as a budget refusal"
        );
    }
    assert!(!super::is_verifier_budget_errno(None));
}

/// Load-refusal detector on real error values, both directions: a
/// LoadError with E2BIG classifies; LoadErrors with other errnos —
/// and non-load errors — never do, whatever the verifier log says.
#[test]
fn verifier_budget_refusal_real_errors() {
    fn load_error(errno: i32) -> aya::programs::ProgramError {
        aya::programs::ProgramError::LoadError {
            io_error: std::io::Error::from_raw_os_error(errno),
            verifier_log: aya_obj::VerifierLog::new("verifier spew".to_string()),
        }
    }
    assert!(super::is_verifier_budget_refusal(&load_error(libc::E2BIG)));
    for errno in [libc::EINVAL, libc::EACCES, libc::EPERM] {
        assert!(
            !super::is_verifier_budget_refusal(&load_error(errno)),
            "errno {errno} must not classify as a budget refusal"
        );
    }
    assert!(!super::is_verifier_budget_refusal(
        &aya::programs::ProgramError::NotLoaded
    ));
}

/// Log-exhaustion twin on real error values: an ENOSPC LoadError
/// classifies; EAGAIN and permission LoadErrors — and non-load
/// errors — never do, whatever the verifier log says.
#[test]
fn verifier_budget_refusal_classifies_log_exhaustion() {
    fn load_error(errno: i32) -> aya::programs::ProgramError {
        aya::programs::ProgramError::LoadError {
            io_error: std::io::Error::from_raw_os_error(errno),
            verifier_log: aya_obj::VerifierLog::new("truncated verifier dump".to_string()),
        }
    }
    assert!(super::is_verifier_budget_refusal(&load_error(libc::ENOSPC)));
    for errno in [libc::EAGAIN, libc::EINVAL, libc::EACCES, libc::EPERM] {
        assert!(
            !super::is_verifier_budget_refusal(&load_error(errno)),
            "errno {errno} must not classify as a budget refusal"
        );
    }
    assert!(!super::is_verifier_budget_refusal(
        &aya::programs::ProgramError::NotLoaded
    ));
}

/// Load-refusal detector, live: a FULL root load either succeeds
/// (bigger-limit kernels) or fails with a classified refusal. The
/// classifier must agree with the real errno in both directions — a
/// misfire fails. Default builds only; featured builds pin the
/// stubbed load in `stubbed_roots_load`.
#[cfg(not(feature = "stub-object-attributes"))]
#[ignore = "root-owned BPF lane; FULL root load refusal is classified"]
#[test]
fn full_root_load_refusal_is_classified() {
    let btf = aya::Btf::from_sys_fs().expect("vmlinux BTF for typed task storage");
    let mut ebpf = super::load_capture_object(
        &btf,
        crate::run::resolve_ring_bytes(None),
        p11scope_ebpf_common::DISCOVERY_BYTES,
    )
    .expect("FULL object parses and creates maps");
    let program: &mut aya::programs::UProbe = ebpf
        .program_mut("p11_entry")
        .unwrap_or_else(|| panic!("FULL object missing p11_entry"))
        .try_into()
        .unwrap_or_else(|error| panic!("p11_entry is not an uprobe: {error}"));
    match program.load() {
        Ok(()) => println!("FULL p11_entry loads on this kernel"),
        Err(error) => {
            if let aya::programs::ProgramError::LoadError { io_error, .. } = &error {
                let errno = io_error
                    .raw_os_error()
                    .expect("a real LoadError carries the BPF_PROG_LOAD errno");
                assert_eq!(
                    super::is_verifier_budget_refusal(&error),
                    errno == libc::E2BIG || errno == libc::ENOSPC,
                    "classifier must agree with errno {errno} in both directions"
                );
                println!("FULL p11_entry refused: errno={errno}");
            } else {
                assert!(
                    !super::is_verifier_budget_refusal(&error),
                    "non-load errors never classify: {error}"
                );
            }
        }
    }
}

/// P0-only ship vehicle, live: stub-featured bytes load both object
/// roots on 1M-budget kernels, where FULL is refused with E2BIG.
/// Featured builds only; the default-build refusal control is
/// `full_root_load_refusal_is_classified`.
#[cfg(feature = "stub-object-attributes")]
#[ignore = "root-owned BPF lane; stubbed p11_entry/p11_return load on 1M kernels"]
#[test]
fn stubbed_roots_load() {
    let btf = aya::Btf::from_sys_fs().expect("vmlinux BTF for typed task storage");
    let mut ebpf = super::load_capture_object(
        &btf,
        crate::run::resolve_ring_bytes(None),
        p11scope_ebpf_common::DISCOVERY_BYTES,
    )
    .expect("stubbed object parses and creates maps");
    for root in ["p11_entry", "p11_return"] {
        let program: &mut aya::programs::UProbe = ebpf
            .program_mut(root)
            .unwrap_or_else(|| panic!("stubbed object missing {root}"))
            .try_into()
            .unwrap_or_else(|error| panic!("{root} is not an uprobe: {error}"));
        program
            .load()
            .unwrap_or_else(|error| panic!("stubbed {root} must load: {error}"));
    }
}

/// Owned provider + driver build for the real-Session retirement cells.
/// The child prints READY, then idles waiting for 'G' (60 s bound) while
/// the Session drives STOP/Q/retirement; nothing ever calls into it.
struct CollectedSessionCell {
    _directory: tempfile::TempDir,
    provider: std::path::PathBuf,
    child: std::process::Child,
    output: std::io::BufReader<std::process::ChildStdout>,
}

impl Drop for CollectedSessionCell {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl CollectedSessionCell {
    fn build() -> anyhow::Result<Self> {
        use anyhow::Context as _;
        let directory = tempfile::tempdir()?;
        let source = directory.path().join("retirement-cell.c");
        std::fs::write(
            &source,
            include_str!("../../tests/fixtures/detailed-thread-exit.c"),
        )?;
        let provider = directory.path().join("provider.so");
        let driver = directory.path().join("driver");
        for is_provider in [true, false] {
            let mut compiler = std::process::Command::new("cc");
            compiler.args([
                "-std=c11",
                "-O2",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-fno-builtin",
                "-fno-stack-protector",
                "-fno-omit-frame-pointer",
            ]);
            if is_provider {
                compiler.args(["-fPIC", "-shared", "-DDETAILED_THREAD_EXIT_PROVIDER"]);
            } else {
                compiler.arg("-ldl");
            }
            let output = compiler
                .arg(&source)
                .arg("-o")
                .arg(if is_provider { &provider } else { &driver })
                .output()?;
            anyhow::ensure!(
                output.status.success(),
                "owned fixture compilation failed: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
        let mut child = std::process::Command::new(&driver)
            .arg(&provider)
            .arg(std::process::id().to_string())
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .die_with_parent()
            .spawn()?;
        let stdout = child.stdout.take().context("fixture output pipe")?;
        let mut cell = Self {
            _directory: directory,
            provider,
            child,
            output: std::io::BufReader::new(stdout),
        };
        cell.expect_ready()?;
        Ok(cell)
    }

    fn expect_ready(&mut self) -> anyhow::Result<()> {
        use std::io::BufRead as _;
        let mut line = String::new();
        self.output.read_line(&mut line)?;
        let fields: Vec<&str> = line.split_whitespace().collect();
        anyhow::ensure!(
            fields.len() == 6 && fields[0] == "READY",
            "owned driver READY line: {line:?}"
        );
        let numbers: Vec<u64> = fields[1..5]
            .iter()
            .map(|field| field.parse())
            .collect::<Result<_, _>>()?;
        let metadata = std::fs::metadata(&self.provider)?;
        use std::os::unix::fs::MetadataExt as _;
        anyhow::ensure!(
            numbers
                == [
                    u64::from(self.child.id()),
                    u64::from(self.child.id()),
                    metadata.dev(),
                    metadata.ino()
                ],
            "READY names this child and provider file: {numbers:?}"
        );
        Ok(())
    }

    /// Pin the owned provider in the child and plan COUNT_ONLY endpoints
    /// at the given file offsets into the provider.
    fn pin_and_plan(
        &self,
        offsets: &[u64],
    ) -> anyhow::Result<(super::PinnedObjects, super::AttachPlan)> {
        use anyhow::Context as _;
        use p11scope_manifest::identity::{mapping_file_key, open_object};
        let view =
            crate::process::ProcessView::open(crate::process::ProcessViewId(0), self.child.id())
                .map_err(anyhow::Error::msg)?;
        let file = open_object(&self.provider).map_err(anyhow::Error::msg)?;
        let mapping = mapping_file_key(&file).map_err(anyhow::Error::msg)?;
        let elf = p11scope_manifest::elf::ElfSnapshot::read(&file).map_err(anyhow::Error::msg)?;
        anyhow::ensure!(elf.abi() == super::ElfAbi::Lp64);
        let key = p11scope_manifest::maps::ObjectKey {
            device: p11scope_manifest::maps::Device {
                major: mapping.device_major,
                minor: mapping.device_minor,
            },
            inode: mapping.inode,
        };
        let module = crate::discovery::scan::ScannedModule {
            table_decode_attempted: false,
            key_is_identity: false,
            module_hint: None,
            mapped_identity: None,
            double_loaded: false,
            same_file_loads: 1,
            pre_copy_up: None,
            view: view.id(),
            mount_namespace: view.mount_namespace(),
            key,
            path: self.provider.display().to_string(),
            tables_scan_finished: false,
            tables_decode_stopped: false,
            decoder_abi: None,
            exports: vec![],
            tables: vec![],
            interfaces: vec![],
        };
        let (pins, skipped) = crate::discovery::identity::pin_scanned_view_objects(
            &view,
            &[module],
            &mut crate::discovery::scan::CaptureWorkBudget::default(),
        )
        .map_err(anyhow::Error::msg)?;
        anyhow::ensure!(
            skipped.is_empty(),
            "owned physical pin refused: {skipped:?}"
        );
        let pinned = pins.pinned().next().context("owned provider pin")?;
        anyhow::ensure!(pinned.key == key);
        let mut slots = Vec::new();
        for (index, offset) in offsets.iter().enumerate() {
            let index = u32::try_from(index)?;
            anyhow::ensure!(elf.is_executable_offset(*offset));
            slots.push(super::Slot {
                index,
                descriptor_index: index,
                object: pinned.id,
                object_path: self.provider.display().to_string(),
                file_offset: *offset,
                names: vec!["C_Initialize".into()],
                aliased: false,
                semantics: super::SlotSemantics::COUNT_ONLY,
                semantic_authorized: false,
                semantic_ambiguous: false,
                fork_safe: false,
                module_ids: vec![],
            });
        }
        let plan = super::AttachPlan::from_slots(slots);
        Ok((pins, plan))
    }

    fn provider_init_offset(&self) -> anyhow::Result<u64> {
        use anyhow::Context as _;
        use p11scope_manifest::identity::open_object;
        let file = open_object(&self.provider).map_err(anyhow::Error::msg)?;
        let elf = p11scope_manifest::elf::ElfSnapshot::read(&file).map_err(anyhow::Error::msg)?;
        let symbol = elf
            .defined_symbol("C_Initialize")
            .map_err(anyhow::Error::msg)?
            .context("owned provider function")?;
        Ok(symbol.file_offset)
    }
}

/// Drive STOP, quiescence and a real STOP/count0 Q on a real Session.
fn collected_cell_stop_to_q(
    session: &mut super::Session,
) -> anyhow::Result<super::CollectedFinishQ> {
    use anyhow::Context as _;
    session.stop_gate().request_stop();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while !session.stop_gate().quiescent() {
        anyhow::ensure!(
            std::time::Instant::now() < deadline,
            "real STOP never reached quiescence"
        );
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    let producers = session
        .drain_producers()
        .context("real Session retains its producers")?;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        if let Some(q) = session.observe_collected_finish_q(&producers, None)? {
            return Ok(q);
        }
        anyhow::ensure!(
            std::time::Instant::now() < deadline,
            "real STOP/count0 never minted Q"
        );
        std::thread::yield_now();
    }
}

fn collected_cell_pool() -> crate::semantics_edge::resources::SemanticResourcePool {
    crate::semantics_edge::resources::SemanticResourcePool::reference_limit(
        crate::semantics_edge::resources::SEMANTIC_TRANSITION_SCRATCH + 2 * 1024 * 1024,
    )
}

fn collected_cell_input(
    slots: Vec<super::Slot>,
    storage: crate::semantics_edge::resources::ResourceLease,
) -> super::RetainedRetirementInput {
    match super::RetainedRetirementInput::from_reserved_removed(slots, storage) {
        Ok(input) => input,
        Err(_) => panic!("a fresh process-local input identity must be available"),
    }
}

/// Prepare/begin/poll through the Session carrier to its exact verdict.
fn collected_cell_drive_to_closed(
    session: &mut super::Session,
    q: &super::CollectedFinishQ,
    removed: Vec<super::Slot>,
    reserve: &crate::semantics_edge::resources::SemanticResourceReserver,
) -> anyhow::Result<super::RetainedRetirementInput> {
    let mut input = Some(collected_cell_input(
        removed,
        reserve
            .reserve(64 * 1024)
            .expect("test pool pays the small removal input"),
    ));
    let ticket = loop {
        let progress = session.prepare_collected_static_retirement(q, &mut input, reserve, 1)?;
        anyhow::ensure!(progress.used == 1);
        match progress.state {
            super::CollectedRetirementState::Preparing => {}
            super::CollectedRetirementState::Prepared(ticket) => break ticket,
            _ => anyhow::bail!("real preparation did not seal its input"),
        }
    };
    loop {
        let progress = session.begin_collected_static_retirement(q, &ticket, 1)?;
        anyhow::ensure!(progress.used == 1);
        match progress.state {
            super::CollectedRetirementState::Transferring => {}
            super::CollectedRetirementState::Pending => break,
            _ => anyhow::bail!("real transfer did not reach its worker"),
        }
    }
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    loop {
        anyhow::ensure!(
            std::time::Instant::now() < deadline,
            "real batch close did not settle"
        );
        let progress = session.poll_collected_static_retirement(q, &ticket, 1)?;
        anyhow::ensure!(progress.used == 1);
        match progress.state {
            super::CollectedRetirementState::Pending => std::thread::yield_now(),
            super::CollectedRetirementState::Closed(input) => return Ok(input),
            _ => anyhow::bail!("real batch did not close exactly"),
        }
    }
}

fn collected_cell_endpoint_links(session: &super::Session, slot: u32) -> usize {
    session
        .links
        .iter()
        .filter(|link| link.slots().contains(&slot))
        .count()
}

fn collected_cell_released(session: &super::Session) -> usize {
    session
        .cleanup_worker
        .as_ref()
        .expect("the prestarted worker stays until terminal detach")
        .progress()
        .released
}

#[ignore = "privileged: real Detailed Session native retirement"]
#[test]
fn collected_retirement_stopped_session_q_closes_original_lp64() -> anyhow::Result<()> {
    let cell = CollectedSessionCell::build()?;
    let init = cell.provider_init_offset()?;
    let (pins, plan) = cell.pin_and_plan(&[init])?;
    let mut session = super::Session::start(
        &plan,
        &super::Scope::Pid(cell.child.id()),
        &pins,
        super::CapturePolicy::Allowlisted,
        None,
        None,
        None,
        super::BackendSelection::Multi,
    )?;
    anyhow::ensure!(
        session.attach_failures().is_empty(),
        "attach failures: {:?}",
        session.attach_failures()
    );
    anyhow::ensure!(session.backend_fallback().is_none());
    anyhow::ensure!(session.has_slot_link(0));
    let q = collected_cell_stop_to_q(&mut session)?;
    anyhow::ensure!(session.mutation_stopped());
    anyhow::ensure!(session.collected_retirement_is_physical());
    let endpoint_links = collected_cell_endpoint_links(&session, 0);
    anyhow::ensure!(
        endpoint_links == 2,
        "entry and return links: {endpoint_links}"
    );
    anyhow::ensure!(collected_cell_released(&session) == 0);
    let closed = collected_cell_drive_to_closed(
        &mut session,
        &q,
        plan.slots.clone(),
        &collected_cell_pool().reserver(),
    )?;
    let (removed, _storage) = closed.into_removed();
    anyhow::ensure!(removed.len() == 1 && removed[0].index == 0);
    anyhow::ensure!(!session.has_slot_link(0), "the closed link is gone");
    anyhow::ensure!(
        collected_cell_released(&session) == endpoint_links,
        "released equals the removed link count"
    );
    eprintln!("retirement-cell multi: closed slot 0, released {endpoint_links}");
    session.detach_producers_driven(|| false, &mut Vec::new())?;
    anyhow::ensure!(session.producers_detached);
    session.mint_native_completion()?;
    eprintln!("retirement-cell multi: terminal detach minted");
    Ok(())
}

/// Revival probe on a live Multi session: an attached slot never
/// clears; after a live detach it clears detached, and finalized
/// while no call is in flight. A planted START or OBJECT_START row
/// for the slot unfinalizes it (removed again right after), and the
/// detached slot re-attaches at the same index — the revival
/// mechanics, with counts continuing in place.
#[ignore = "privileged: real Detailed Session revival probe"]
#[test]
fn revival_probe_clears_a_live_detached_slot_lp64() -> anyhow::Result<()> {
    use anyhow::Context as _;
    use std::collections::BTreeSet as Set;
    let cell = CollectedSessionCell::build()?;
    let init = cell.provider_init_offset()?;
    let (pins, plan) = cell.pin_and_plan(&[init])?;
    let mut session = super::Session::start(
        &plan,
        &super::Scope::Pid(cell.child.id()),
        &pins,
        super::CapturePolicy::Allowlisted,
        None,
        None,
        None,
        super::BackendSelection::Multi,
    )?;
    anyhow::ensure!(
        session.attach_failures().is_empty(),
        "attach failures: {:?}",
        session.attach_failures()
    );
    anyhow::ensure!(session.has_slot_link(0));
    let retired: Set<usize> = Set::from([0]);
    anyhow::ensure!(
        session.revival_detached(&retired).is_empty(),
        "live links never clear"
    );
    anyhow::ensure!(
        session.revival_finalized(0),
        "no call yet: entered equals returned, no START row"
    );
    // A planted in-flight row unfinalizes the slot; removing it
    // finalizes again. Value bytes are opaque to the scan.
    let fake = p11scope_ebpf_common::StartKey {
        pid_tgid: u64::MAX,
        slot: 0,
        _pad: 0,
    };
    {
        let mut starts: aya::maps::HashMap<
            _,
            p11scope_ebpf_common::StartKey,
            p11scope_ebpf_common::CallStart,
        > = aya::maps::HashMap::try_from(session.ebpf.map_mut("START").context("START map")?)?;
        starts.insert(fake, p11scope_ebpf_common::CallStart::default(), 0)?;
    }
    anyhow::ensure!(
        !session.revival_finalized(0),
        "an in-flight START row blocks finality"
    );
    {
        let mut starts: aya::maps::HashMap<
            _,
            p11scope_ebpf_common::StartKey,
            p11scope_ebpf_common::CallStart,
        > = aya::maps::HashMap::try_from(session.ebpf.map_mut("START").context("START map")?)?;
        starts.remove(&fake)?;
    }
    {
        let mut object_starts: aya::maps::HashMap<
            _,
            p11scope_ebpf_common::StartKey,
            [u8; size_of::<p11scope_ebpf_common::object_wire::ObjectStart>()],
        > = aya::maps::HashMap::try_from(
            session
                .ebpf
                .map_mut("OBJECT_START")
                .context("OBJECT_START map")?,
        )?;
        object_starts.insert(
            fake,
            [0u8; size_of::<p11scope_ebpf_common::object_wire::ObjectStart>()],
            0,
        )?;
    }
    anyhow::ensure!(
        !session.revival_finalized(0),
        "an in-flight OBJECT_START row blocks finality"
    );
    {
        let mut object_starts: aya::maps::HashMap<
            _,
            p11scope_ebpf_common::StartKey,
            [u8; size_of::<p11scope_ebpf_common::object_wire::ObjectStart>()],
        > = aya::maps::HashMap::try_from(
            session
                .ebpf
                .map_mut("OBJECT_START")
                .context("OBJECT_START map")?,
        )?;
        object_starts.remove(&fake)?;
    }
    anyhow::ensure!(
        session.revival_finalized(0),
        "finalized again once no row names the slot"
    );
    // A live detach clears the slot; it re-attaches at the same index.
    session.detach_slots(&plan.slots)?;
    anyhow::ensure!(!session.has_slot_link(0), "the live detach closed it");
    anyhow::ensure!(
        session.revival_detached(&retired) == Set::from([0]),
        "a live-detached Multi slot clears"
    );
    anyhow::ensure!(session.revival_finalized(0));
    session.attach_targets(&plan.slots, &pins, &Set::new())?;
    anyhow::ensure!(session.has_slot_link(0), "revival re-attaches it");
    anyhow::ensure!(
        session.revival_detached(&retired).is_empty(),
        "re-attached links never clear"
    );
    eprintln!("retirement-cell multi: revival probe cleared and re-attached slot 0");
    Ok(())
}

/// Revival probe on a live Multi session with a forced detach
/// failure: the failed slot lands in the detach quarantine and never
/// re-clears for revival — across repeated refreshes — so no tick
/// loop re-admits it, and `attach_failures` grows only by explicit
/// re-admission attempts, never by revival. A clean detach first
/// proves this probe observes real clearing (healthy control); the
/// forced failure then proves the quarantine skip.
#[ignore = "privileged: real Detailed Session revival probe"]
#[test]
fn revival_probe_skips_a_quarantined_slot_after_a_failed_detach_lp64() -> anyhow::Result<()> {
    use anyhow::Context as _;
    use std::collections::BTreeSet as Set;
    let cell = CollectedSessionCell::build()?;
    let init = cell.provider_init_offset()?;
    let (pins, plan) = cell.pin_and_plan(&[init])?;
    let mut session = super::Session::start(
        &plan,
        &super::Scope::Pid(cell.child.id()),
        &pins,
        super::CapturePolicy::Allowlisted,
        None,
        None,
        None,
        super::BackendSelection::Multi,
    )?;
    anyhow::ensure!(
        session.attach_failures().is_empty(),
        "attach failures: {:?}",
        session.attach_failures()
    );
    anyhow::ensure!(session.has_slot_link(0));
    // The fault-injection id is unknown to the live program: its aya
    // link table holds no singles links on a Multi session, so
    // detaching it fails in userspace without touching the kernel.
    {
        let probe: &mut aya::programs::UProbe = session
            .ebpf
            .program_mut("p11_entry")
            .context("live p11_entry program")?
            .try_into()?;
        anyhow::ensure!(
            probe.detach(dummy_uprobe_link_id()).is_err(),
            "the injected id must be unknown to the live program"
        );
    }
    // Healthy control: a clean live detach clears for revival.
    let retired: Set<usize> = Set::from([0]);
    session.detach_slots(&plan.slots)?;
    anyhow::ensure!(!session.has_slot_link(0), "the live detach closed it");
    anyhow::ensure!(
        session.revival_detached(&retired) == Set::from([0]),
        "a clean live-detached Multi slot clears"
    );
    session.attach_targets(&plan.slots, &pins, &Set::new())?;
    anyhow::ensure!(session.has_slot_link(0), "re-attached before the fault");
    // Force the detach failure through the production detach path: a
    // registry link whose aya id is unknown passes the program
    // preflight, then fails the detach and quarantines its slot.
    session.links.push(super::RegisteredLink::UProbe {
        program: "p11_entry",
        slot: 0,
        id: dummy_uprobe_link_id(),
        registration: None,
    });
    let failures_before = session.attach_failures().len();
    let detached = session.detach_slots(&plan.slots);
    anyhow::ensure!(detached.is_err(), "the forced detach failure surfaces");
    anyhow::ensure!(
        !session.has_slot_link(0),
        "links are extracted despite the failure"
    );
    // The quarantined slot never re-clears, however often the engine
    // refreshes: no revival loop, and refreshes add no failures.
    for round in 0..3 {
        anyhow::ensure!(
            session.revival_detached(&retired).is_empty(),
            "quarantined slot 0 re-cleared on refresh {round}"
        );
    }
    anyhow::ensure!(
        session.attach_failures().len() == failures_before,
        "refreshes add no attach failures: {:?}",
        session.attach_failures()
    );
    // An explicit re-admission refuses once, naming the quarantine,
    // and the slot still never re-clears afterwards.
    let (failed, completed) = session.attach_targets(&plan.slots, &pins, &Set::new())?;
    anyhow::ensure!(completed.is_empty(), "quarantined slot attaches nothing");
    anyhow::ensure!(failed == vec![0], "quarantined slot 0 refused: {failed:?}");
    anyhow::ensure!(
        session.attach_failures().len() == failures_before + 1,
        "one explicit refusal, one failure: {:?}",
        session.attach_failures()
    );
    anyhow::ensure!(
        session
            .attach_failures()
            .last()
            .is_some_and(|(slot, reason)| {
                *slot == 0 && reason.contains("quarantined after detach failure")
            }),
        "the refusal names the quarantine: {:?}",
        session.attach_failures()
    );
    for round in 0..3 {
        anyhow::ensure!(
            session.revival_detached(&retired).is_empty(),
            "quarantined slot 0 re-cleared after refusal {round}"
        );
    }
    eprintln!("retirement-cell multi: quarantined slot 0 never re-cleared");
    Ok(())
}

/// Owned tight-loop rig for the in-place downgrade: a provider
/// exporting C_Initialize plus a driver running scripted GO/DONE
/// bursts with one provider-gated call per burst (see
/// `tests/fixtures/downgrade-tight-loop.c`).
struct DowngradeTightLoopCell {
    _directory: tempfile::TempDir,
    provider: std::path::PathBuf,
    child: std::process::Child,
    output: std::io::BufReader<std::process::ChildStdout>,
    input: std::process::ChildStdin,
}

impl Drop for DowngradeTightLoopCell {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl DowngradeTightLoopCell {
    fn build() -> anyhow::Result<Self> {
        use anyhow::Context as _;
        let directory = tempfile::tempdir()?;
        let source = directory.path().join("tight-loop-cell.c");
        std::fs::write(
            &source,
            include_str!("../../tests/fixtures/downgrade-tight-loop.c"),
        )?;
        let provider = directory.path().join("provider.so");
        let driver = directory.path().join("driver");
        for is_provider in [true, false] {
            let mut compiler = std::process::Command::new("cc");
            compiler.args([
                "-std=c11",
                "-O2",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-fno-builtin",
                "-fno-stack-protector",
                "-fno-omit-frame-pointer",
            ]);
            if is_provider {
                compiler.args(["-fPIC", "-shared", "-DDOWNGRADE_TIGHT_LOOP_PROVIDER"]);
            } else {
                compiler.arg("-ldl");
            }
            let output = compiler
                .arg(&source)
                .arg("-o")
                .arg(if is_provider { &provider } else { &driver })
                .output()?;
            anyhow::ensure!(
                output.status.success(),
                "owned fixture compilation failed: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
        let mut child = std::process::Command::new(&driver)
            .arg(&provider)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .die_with_parent()
            .spawn()?;
        let stdout = child.stdout.take().context("fixture output pipe")?;
        let stdin = child.stdin.take().context("fixture input pipe")?;
        let mut cell = Self {
            _directory: directory,
            provider,
            child,
            output: std::io::BufReader::new(stdout),
            input: stdin,
        };
        cell.expect_ready()?;
        Ok(cell)
    }

    fn expect_ready(&mut self) -> anyhow::Result<()> {
        use std::io::BufRead as _;
        let mut line = String::new();
        self.output.read_line(&mut line)?;
        let fields: Vec<&str> = line.split_whitespace().collect();
        anyhow::ensure!(
            fields.len() == 4 && fields[0] == "READY",
            "owned driver READY line: {line:?}"
        );
        let numbers: Vec<u64> = fields[1..4]
            .iter()
            .map(|field| field.parse())
            .collect::<Result<_, _>>()?;
        let metadata = std::fs::metadata(&self.provider)?;
        use std::os::unix::fs::MetadataExt as _;
        anyhow::ensure!(
            numbers == [u64::from(self.child.id()), metadata.dev(), metadata.ino()],
            "READY names this child and provider file: {numbers:?}"
        );
        Ok(())
    }

    fn send_go(&mut self, count: u64) -> anyhow::Result<()> {
        use std::io::Write as _;
        writeln!(self.input, "GO {count}")?;
        self.input.flush()?;
        Ok(())
    }

    fn send_open_burst(&mut self, count: u64) -> anyhow::Result<()> {
        use std::io::Write as _;
        writeln!(self.input, "OS {count}")?;
        self.input.flush()?;
        Ok(())
    }

    fn await_held(&mut self) -> anyhow::Result<()> {
        use std::io::BufRead as _;
        let mut line = String::new();
        self.output.read_line(&mut line)?;
        anyhow::ensure!(line.trim_end() == "HELD", "gated call held: {line:?}");
        Ok(())
    }

    fn send_continue(&mut self) -> anyhow::Result<()> {
        use std::io::Write as _;
        writeln!(self.input, "C")?;
        self.input.flush()?;
        Ok(())
    }

    fn await_done(&mut self, count: u64) -> anyhow::Result<()> {
        use std::io::BufRead as _;
        let mut line = String::new();
        self.output.read_line(&mut line)?;
        let fields: Vec<&str> = line.split_whitespace().collect();
        anyhow::ensure!(
            fields.len() == 2 && fields[0] == "DONE",
            "burst done line: {line:?}"
        );
        let done: u64 = fields[1].parse()?;
        anyhow::ensure!(done == count, "ground truth {done} != requested {count}");
        Ok(())
    }

    fn finish(&mut self) -> anyhow::Result<()> {
        use std::io::Write as _;
        writeln!(self.input, "F")?;
        self.input.flush()?;
        let status = self.child.wait()?;
        anyhow::ensure!(status.success(), "fixture exit: {status:?}");
        Ok(())
    }

    /// Pin the owned provider in the child and plan semantic
    /// C_Initialize endpoints at the given file offsets.
    fn pin_and_plan_semantic(
        &self,
        offsets: &[u64],
    ) -> anyhow::Result<(super::PinnedObjects, super::AttachPlan)> {
        let endpoints: Vec<(&str, u64)> = offsets
            .iter()
            .map(|offset| ("C_Initialize", *offset))
            .collect();
        self.pin_and_plan(&endpoints)
    }

    /// Pin the owned provider in the child and plan one semantic
    /// endpoint per (name, file offset) pair.
    fn pin_and_plan(
        &self,
        endpoints: &[(&str, u64)],
    ) -> anyhow::Result<(super::PinnedObjects, super::AttachPlan)> {
        use anyhow::Context as _;
        use p11scope_manifest::identity::{mapping_file_key, open_object};
        let view =
            crate::process::ProcessView::open(crate::process::ProcessViewId(0), self.child.id())
                .map_err(anyhow::Error::msg)?;
        let file = open_object(&self.provider).map_err(anyhow::Error::msg)?;
        let mapping = mapping_file_key(&file).map_err(anyhow::Error::msg)?;
        let elf = p11scope_manifest::elf::ElfSnapshot::read(&file).map_err(anyhow::Error::msg)?;
        anyhow::ensure!(elf.abi() == super::ElfAbi::Lp64);
        let key = p11scope_manifest::maps::ObjectKey {
            device: p11scope_manifest::maps::Device {
                major: mapping.device_major,
                minor: mapping.device_minor,
            },
            inode: mapping.inode,
        };
        let module = crate::discovery::scan::ScannedModule {
            table_decode_attempted: false,
            key_is_identity: false,
            module_hint: None,
            mapped_identity: None,
            double_loaded: false,
            same_file_loads: 1,
            pre_copy_up: None,
            view: view.id(),
            mount_namespace: view.mount_namespace(),
            key,
            path: self.provider.display().to_string(),
            tables_scan_finished: false,
            tables_decode_stopped: false,
            decoder_abi: None,
            exports: vec![],
            tables: vec![],
            interfaces: vec![],
        };
        let (pins, skipped) = crate::discovery::identity::pin_scanned_view_objects(
            &view,
            &[module],
            &mut crate::discovery::scan::CaptureWorkBudget::default(),
        )
        .map_err(anyhow::Error::msg)?;
        anyhow::ensure!(
            skipped.is_empty(),
            "owned physical pin refused: {skipped:?}"
        );
        let pinned = pins.pinned().next().context("owned provider pin")?;
        anyhow::ensure!(pinned.key == key);
        let mut slots = Vec::new();
        for (index, (name, offset)) in endpoints.iter().enumerate() {
            let index = u32::try_from(index)?;
            let (descriptor, ambiguous) = crate::kinds::descriptor_index(&[(*name).to_string()]);
            anyhow::ensure!(
                !ambiguous && descriptor != 0,
                "{name} takes a semantic descriptor"
            );
            let semantics = crate::kinds::DESCRIPTORS[descriptor as usize];
            anyhow::ensure!(elf.is_executable_offset(*offset));
            slots.push(super::Slot {
                index,
                descriptor_index: descriptor,
                object: pinned.id,
                object_path: self.provider.display().to_string(),
                file_offset: *offset,
                names: vec![(*name).into()],
                aliased: false,
                semantics,
                semantic_authorized: true,
                semantic_ambiguous: false,
                fork_safe: false,
                module_ids: vec![],
            });
        }
        let plan = super::AttachPlan::from_slots(slots);
        Ok((pins, plan))
    }

    fn provider_init_offset(&self) -> anyhow::Result<u64> {
        self.provider_symbol_offset("C_Initialize")
    }

    fn provider_symbol_offset(&self, name: &str) -> anyhow::Result<u64> {
        use anyhow::Context as _;
        use p11scope_manifest::identity::open_object;
        let file = open_object(&self.provider).map_err(anyhow::Error::msg)?;
        let elf = p11scope_manifest::elf::ElfSnapshot::read(&file).map_err(anyhow::Error::msg)?;
        let symbol = elf
            .defined_symbol(name)
            .map_err(anyhow::Error::msg)?
            .context("owned provider function")?;
        Ok(symbol.file_offset)
    }
}

fn downgrade_tight_loop_stats(session: &super::Session, slot: u32) -> anyhow::Result<(u64, u64)> {
    use anyhow::Context as _;
    let stats: aya::maps::PerCpuArray<_, p11scope_ebpf_common::SlotStats> =
        aya::maps::PerCpuArray::try_from(session.ebpf.map("STATS").context("STATS map")?)?;
    let per_cpu = stats.get(&slot, 0)?;
    let mut entered = 0u64;
    let mut returned = 0u64;
    for cpu in per_cpu.iter() {
        entered = entered.saturating_add(cpu.entered);
        returned = returned.saturating_add(cpu.returned);
    }
    Ok((entered, returned))
}

fn downgrade_tight_loop_switch(session: &super::Session, slot: u32) -> anyhow::Result<u32> {
    use anyhow::Context as _;
    let gate: aya::maps::Array<_, u32> = aya::maps::Array::try_from(
        session
            .ebpf
            .map("SLOT_COUNT_ONLY")
            .context("SLOT_COUNT_ONLY map")?,
    )?;
    Ok(gate.get(&slot, 0)?)
}

fn downgrade_tight_loop_evidence(session: &super::Session) -> anyhow::Result<(u64, u64, u64)> {
    use anyhow::Context as _;
    use p11scope_ebpf_common::{
        EVIDENCE_RING_LOSS, EVIDENCE_SEMANTIC_CAPTURE_FAILURES, EVIDENCE_UNMATCHED_RETURNS,
    };
    let map: aya::maps::PerCpuArray<_, u64> =
        aya::maps::PerCpuArray::try_from(session.ebpf.map("EVIDENCE").context("EVIDENCE")?)?;
    let total = |index| -> anyhow::Result<u64> { Ok(map.get(&index, 0)?.iter().copied().sum()) };
    Ok((
        total(EVIDENCE_RING_LOSS)?,
        total(EVIDENCE_UNMATCHED_RETURNS)?,
        total(EVIDENCE_SEMANTIC_CAPTURE_FAILURES)?,
    ))
}

fn downgrade_tight_loop_links(session: &super::Session) -> Vec<(Vec<u32>, super::ProducerProgram)> {
    session
        .links
        .iter()
        .map(|link| (link.slots().to_vec(), link.producer()))
        .collect()
}

/// Drain every pending EVENTS record through the session's own
/// retained consumer, so the next burst starts from an empty ring.
fn downgrade_drain_events(session: &mut super::Session) -> anyhow::Result<()> {
    use core::ops::ControlFlow;
    session
        .event_drain()?
        .poll(None, |_| ControlFlow::Continue(()));
    Ok(())
}

/// Collect exactly `want` call events through the session's own
/// retained consumer, failing loudly on timeout.
fn downgrade_collect_events(
    session: &mut super::Session,
    want: usize,
) -> anyhow::Result<Vec<p11scope_ebpf_common::Event>> {
    use core::ops::ControlFlow;
    let mut out = Vec::new();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while out.len() < want {
        session.event_drain()?.poll(None, |event| {
            out.push(event);
            ControlFlow::Continue(())
        });
        if out.len() >= want {
            break;
        }
        anyhow::ensure!(
            std::time::Instant::now() < deadline,
            "timed out waiting for {want} events, got {}",
            out.len()
        );
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    Ok(out)
}

/// In-place downgrade (A′) tight loop: fifty semantic→count-only
/// downgrades on one live slot, each landing while a call is
/// provably in flight (the burst's gated call holds inside the
/// provider). Every round keeps exact accounting (entered ==
/// returned == ground truth), the link set never changes (no
/// detach, no attach), the switch reads back set and the retained
/// slot follows the count-only descriptor. Across all rounds no
/// EVIDENCE fault fires and no physical gap opens. Between rounds
/// a white-box reset (switch cell 0, retained slot restored) opens
/// the next identical downgrade; the downgrade itself always runs
/// the production path.
#[ignore = "privileged: in-place count-only downgrade tight loop"]
#[test]
fn downgrade_in_place_tight_loop_keeps_exact_counts_lp64() -> anyhow::Result<()> {
    use anyhow::Context as _;
    const ROUNDS: u64 = 50;
    const CALLS_PER_ROUND: u64 = 500;
    let mut rig = DowngradeTightLoopCell::build()?;
    let init = rig.provider_init_offset()?;
    let (pins, plan) = rig.pin_and_plan_semantic(&[init])?;
    let mut session = super::Session::start_armed(
        &plan,
        &super::Scope::Pid(rig.child.id()),
        &pins,
        super::CapturePolicy::Allowlisted,
        None,
        None,
        None,
        super::BackendSelection::Multi,
    )?;
    anyhow::ensure!(
        session.attach_failures().is_empty(),
        "attach failures: {:?}",
        session.attach_failures()
    );
    anyhow::ensure!(session.has_slot_link(0));
    let original = session
        .retained_static
        .get(&0)
        .context("retained slot 0")?
        .slot
        .clone();
    anyhow::ensure!(original.descriptor_index != 0, "the cell starts semantic");
    let links_before = downgrade_tight_loop_links(&session);
    anyhow::ensure!(
        links_before
            .iter()
            .any(|(_, program)| *program == super::ProducerProgram::UProbe("p11_entry")),
        "the live entry link is the plain endpoint: {links_before:?}"
    );
    let (entered_base, returned_base) = downgrade_tight_loop_stats(&session, 0)?;
    anyhow::ensure!(
        entered_base == 0 && returned_base == 0,
        "the idle child made no calls before the first burst: {entered_base}/{returned_base}"
    );
    let evidence_base = downgrade_tight_loop_evidence(&session)?;
    anyhow::ensure!(
        session.physical_gap_summary().episodes == 0,
        "a fresh session opens with no physical gap"
    );
    // Descriptor 0 with semantic semantics is not a count-only
    // slot: the downgrade refuses it by name before any write, so
    // userspace metadata and the BPF slot cannot disagree.
    {
        let mut semantic_zero = original.clone();
        semantic_zero.descriptor_index = 0;
        let refused = session.downgrade_in_place(std::slice::from_ref(&semantic_zero));
        anyhow::ensure!(
            refused.downgraded.is_empty()
                && refused.refused
                    == vec![(0, super::InPlaceDowngradeRefusal::NewSemanticsNotCountOnly)],
            "semantic descriptor 0 refuses by name: {refused:?}"
        );
        anyhow::ensure!(
            downgrade_tight_loop_switch(&session, 0)? == 0,
            "the refused downgrade wrote nothing"
        );
    }
    for round in 0..ROUNDS {
        rig.send_go(CALLS_PER_ROUND)?;
        rig.await_held()?;
        let (entered, returned) = downgrade_tight_loop_stats(&session, 0)?;
        anyhow::ensure!(
            entered > returned,
            "round {round}: no call in flight at downgrade time"
        );
        let mut narrowed = original.clone();
        narrowed.descriptor_index = 0;
        narrowed.semantics = super::SlotSemantics::COUNT_ONLY;
        let outcome = session.downgrade_in_place(std::slice::from_ref(&narrowed));
        anyhow::ensure!(
            outcome.downgraded == vec![0] && outcome.refused.is_empty(),
            "round {round}: downgrade outcome: {outcome:?}"
        );
        anyhow::ensure!(
            downgrade_tight_loop_links(&session) == links_before,
            "round {round}: the link set changed across the downgrade"
        );
        anyhow::ensure!(
            downgrade_tight_loop_switch(&session, 0)? == 1,
            "round {round}: the switch did not read back set"
        );
        anyhow::ensure!(
            session
                .retained_static
                .get(&0)
                .is_some_and(|retained| retained.slot.descriptor_index == 0),
            "round {round}: retained slot did not follow the downgrade"
        );
        rig.send_continue()?;
        rig.await_done(CALLS_PER_ROUND)?;
        let (entered, returned) = downgrade_tight_loop_stats(&session, 0)?;
        let expected = entered_base + (round + 1) * CALLS_PER_ROUND;
        anyhow::ensure!(
            entered == expected && returned == expected,
            "round {round}: entered {entered} returned {returned}, ground truth {expected}"
        );
        anyhow::ensure!(
            session.attach_failures().is_empty(),
            "round {round}: attach failures: {:?}",
            session.attach_failures()
        );
        // White-box inter-round reset: reopen the identical
        // semantic pre-state for the next production downgrade.
        {
            let switch = session
                .ebpf
                .map_mut("SLOT_COUNT_ONLY")
                .context("switch map")?;
            let mut gate = aya::maps::Array::<_, u32>::try_from(switch)?;
            gate.set(0, 0, 0)?;
            anyhow::ensure!(gate.get(&0, 0)? == 0, "round {round}: reset did not clear");
        }
        session
            .retained_static
            .get_mut(&0)
            .context("retained slot 0")?
            .slot = original.clone();
    }
    anyhow::ensure!(
        downgrade_tight_loop_evidence(&session)? == evidence_base,
        "fifty downgrades fault no ring loss, unmatched return or capture failure"
    );
    anyhow::ensure!(
        session.physical_gap_summary().episodes == 0,
        "fifty downgrades open no physical gap"
    );
    eprintln!("downgrade tight loop: {ROUNDS} downgrades, exact counts, links unchanged");
    rig.finish()?;
    Ok(())
}

/// In-place downgrade (A′) attach guard, behavioral: with the
/// switch unset a detached slot reattaches semantically; once a
/// downgrade sets the switch, a semantic attach at that index
/// refuses through `attach_targets` (failed + named
/// attach-failure, no link), while a count-only attach stays
/// admitted. The absent/wrong-shape map arms keep today's skip
/// and are pinned by the source twin beside this cell.
#[ignore = "privileged: attach over a set switch refuses semantic, admits count-only"]
#[test]
fn attach_over_a_set_switch_refuses_semantic_admits_count_only_lp64() -> anyhow::Result<()> {
    use anyhow::Context as _;
    let mut rig = DowngradeTightLoopCell::build()?;
    let init = rig.provider_init_offset()?;
    let (pins, plan) = rig.pin_and_plan_semantic(&[init])?;
    let mut session = super::Session::start_armed(
        &plan,
        &super::Scope::Pid(rig.child.id()),
        &pins,
        super::CapturePolicy::Allowlisted,
        None,
        None,
        None,
        super::BackendSelection::Singles,
    )?;
    anyhow::ensure!(
        session.attach_failures().is_empty(),
        "attach failures: {:?}",
        session.attach_failures()
    );
    anyhow::ensure!(session.has_slot_link(0));
    let original = session
        .retained_static
        .get(&0)
        .context("retained slot 0")?
        .slot
        .clone();
    anyhow::ensure!(original.descriptor_index != 0, "the cell starts semantic");
    // Unset control: a detached slot reattaches semantically.
    session.detach_slots(&plan.slots)?;
    anyhow::ensure!(!session.has_slot_link(0), "the detach closed the link");
    let (failed, _) =
        session.attach_targets(&plan.slots, &pins, &std::collections::BTreeSet::new())?;
    anyhow::ensure!(
        failed.is_empty() && session.has_slot_link(0),
        "unset switch admits the semantic reattach: failed={failed:?}"
    );
    // Downgrade sets the switch; the semantic reattach refuses.
    let mut narrowed = original.clone();
    narrowed.descriptor_index = 0;
    narrowed.semantics = super::SlotSemantics::COUNT_ONLY;
    let outcome = session.downgrade_in_place(std::slice::from_ref(&narrowed));
    anyhow::ensure!(
        outcome.downgraded == vec![0] && outcome.refused.is_empty(),
        "downgrade outcome: {outcome:?}"
    );
    anyhow::ensure!(
        downgrade_tight_loop_switch(&session, 0)? == 1,
        "the switch did not read back set"
    );
    session.detach_slots(&plan.slots)?;
    anyhow::ensure!(!session.has_slot_link(0), "the detach closed the link");
    let failures_before = session.attach_failures().len();
    let (failed, _) = session.attach_targets(
        std::slice::from_ref(&original),
        &pins,
        &std::collections::BTreeSet::new(),
    )?;
    anyhow::ensure!(
        failed == vec![0],
        "a set switch refuses the semantic attach: failed={failed:?}"
    );
    anyhow::ensure!(
        !session.has_slot_link(0),
        "the refused attach opened no link"
    );
    anyhow::ensure!(
        session.attach_failures()[failures_before..]
            .iter()
            .any(|(slot, reason)| *slot == 0 && reason.contains("count-only switch is set")),
        "the refusal names the set switch: {:?}",
        session.attach_failures()
    );
    // Count-only stays admitted over the set switch.
    let (failed, _) = session.attach_targets(
        std::slice::from_ref(&narrowed),
        &pins,
        &std::collections::BTreeSet::new(),
    )?;
    anyhow::ensure!(
        failed.is_empty() && session.has_slot_link(0),
        "a set switch admits the count-only attach: failed={failed:?}"
    );
    eprintln!("attach guard: unset admits, set refuses semantic and admits count-only");
    rig.finish()?;
    Ok(())
}

/// Stale-switch recovery, behavioral: downgrade a semantic slot,
/// detach it, then replace it with the semantic descriptor
/// through the sanctioned detach+replace path. The replacement
/// clears the count-only cell before the new link goes live, so
/// the reattached slot captures arguments again. A narrowed
/// control burst between downgrade and detach proves the rig
/// distinguishes narrowed from captured calls on the same slot.
#[ignore = "privileged: detach+replace over a set switch recovers semantic capture"]
#[test]
fn downgrade_detach_replace_to_semantic_captures_arguments_lp64() -> anyhow::Result<()> {
    use anyhow::Context as _;
    use p11scope_ebpf_common::SESSION_NONE;
    const BURST: u64 = 5;
    let mut rig = DowngradeTightLoopCell::build()?;
    let open = rig.provider_symbol_offset("C_OpenSession")?;
    let (pins, mut plan) = rig.pin_and_plan(&[("C_OpenSession", open)])?;
    let mut session = super::Session::start_armed(
        &plan,
        &super::Scope::Pid(rig.child.id()),
        &pins,
        super::CapturePolicy::Allowlisted,
        None,
        None,
        None,
        super::BackendSelection::Singles,
    )?;
    anyhow::ensure!(
        session.attach_failures().is_empty(),
        "attach failures: {:?}",
        session.attach_failures()
    );
    anyhow::ensure!(session.has_slot_link(0));
    let original = session
        .retained_static
        .get(&0)
        .context("retained slot 0")?
        .slot
        .clone();
    anyhow::ensure!(original.descriptor_index != 0, "the cell starts semantic");
    // Narrowed control: downgrade, then prove the same slot's
    // calls carry no captured arguments.
    let mut narrowed = original.clone();
    narrowed.descriptor_index = 0;
    narrowed.semantics = super::SlotSemantics::COUNT_ONLY;
    let outcome = session.downgrade_in_place(std::slice::from_ref(&narrowed));
    anyhow::ensure!(
        outcome.downgraded == vec![0] && outcome.refused.is_empty(),
        "downgrade outcome: {outcome:?}"
    );
    downgrade_drain_events(&mut session)?;
    rig.send_open_burst(BURST)?;
    rig.await_done(BURST)?;
    let events = downgrade_collect_events(&mut session, BURST as usize)?;
    anyhow::ensure!(events.len() == BURST as usize);
    for event in &events {
        anyhow::ensure!(
            event.slot == 0
                && event.rv == 0
                && event.slot_id == 0
                && event.flags == 0
                && event.session == SESSION_NONE,
            "narrowed call must carry no arguments: slot={} rv={} slot_id={} flags={} session={}",
            event.slot,
            event.rv,
            event.slot_id,
            event.flags,
            event.session
        );
    }
    // Detach, then replace with the semantic descriptor: the
    // replacement clears the cell before the new link goes live.
    session.detach_slots(&plan.slots)?;
    anyhow::ensure!(!session.has_slot_link(0), "the detach closed the link");
    let failures_before = session.attach_failures().len();
    let outcome = session.replace_targets(&mut plan, std::slice::from_ref(&original), &pins)?;
    anyhow::ensure!(
        outcome.completed.iter().any(|(index, _)| *index == 0) && !outcome.failed_detach,
        "the semantic replacement must complete without a failed detach"
    );
    anyhow::ensure!(
        session.attach_failures().len() == failures_before,
        "the replacement must record no attach failure: {:?}",
        session.attach_failures()
    );
    anyhow::ensure!(session.has_slot_link(0), "the replacement opened no link");
    anyhow::ensure!(
        downgrade_tight_loop_switch(&session, 0)? == 0,
        "the replacement left the switch set"
    );
    anyhow::ensure!(
        session
            .retained_static
            .get(&0)
            .is_some_and(|retained| retained.slot.descriptor_index == original.descriptor_index),
        "retained slot did not follow the semantic replacement"
    );
    // The reattached slot captures arguments again.
    downgrade_drain_events(&mut session)?;
    rig.send_open_burst(BURST)?;
    rig.await_done(BURST)?;
    let events = downgrade_collect_events(&mut session, BURST as usize)?;
    anyhow::ensure!(events.len() == BURST as usize);
    for event in &events {
        anyhow::ensure!(
            event.slot == 0
                && event.rv == 0
                && event.slot_id == 7
                && event.flags == 6
                && event.session == 0x1234,
            "replaced call must capture arguments: slot={} rv={} slot_id={} flags={} session={}",
            event.slot,
            event.rv,
            event.slot_id,
            event.flags,
            event.session
        );
    }
    eprintln!("replace: downgraded slot reattached semantic captures arguments");
    rig.finish()?;
    Ok(())
}

/// Unarmed downgrade refusal, behavioral: a session started
/// without count-only arming refuses in-place downgrade before
/// any map write — the BPF entry of such a session never reads
/// the switch — so the slot keeps its links, its retained
/// descriptor and a cleared cell.
#[ignore = "privileged: unarmed sessions refuse in-place downgrade"]
#[test]
fn unarmed_session_refuses_in_place_downgrade_lp64() -> anyhow::Result<()> {
    use anyhow::Context as _;
    let mut rig = DowngradeTightLoopCell::build()?;
    let init = rig.provider_init_offset()?;
    let (pins, plan) = rig.pin_and_plan_semantic(&[init])?;
    let mut session = super::Session::start(
        &plan,
        &super::Scope::Pid(rig.child.id()),
        &pins,
        super::CapturePolicy::Allowlisted,
        None,
        None,
        None,
        super::BackendSelection::Singles,
    )?;
    anyhow::ensure!(
        session.attach_failures().is_empty(),
        "attach failures: {:?}",
        session.attach_failures()
    );
    anyhow::ensure!(session.has_slot_link(0));
    let original = session
        .retained_static
        .get(&0)
        .context("retained slot 0")?
        .slot
        .clone();
    anyhow::ensure!(original.descriptor_index != 0, "the cell starts semantic");
    let mut narrowed = original.clone();
    narrowed.descriptor_index = 0;
    narrowed.semantics = super::SlotSemantics::COUNT_ONLY;
    let outcome = session.downgrade_in_place(std::slice::from_ref(&narrowed));
    anyhow::ensure!(
        outcome.downgraded.is_empty() && outcome.refused.len() == 1 && outcome.refused[0].0 == 0,
        "unarmed downgrade must refuse without narrowing: {outcome:?}"
    );
    anyhow::ensure!(
        downgrade_tight_loop_switch(&session, 0)? == 0,
        "the refused downgrade wrote the switch"
    );
    anyhow::ensure!(session.has_slot_link(0), "the refusal closed the link");
    anyhow::ensure!(
        session
            .retained_static
            .get(&0)
            .is_some_and(|retained| retained.slot.descriptor_index == original.descriptor_index),
        "the refusal moved the retained descriptor"
    );
    eprintln!("unarmed: in-place downgrade refuses without narrowing");
    rig.finish()?;
    Ok(())
}

/// Stale-switch rebuild guard, behavioral: a white-box set cell
/// under a retained semantic survivor — exactly what a refused
/// downgrade commit leaves behind — must refuse the survivor's
/// reattach during a partial multi-group rebuild instead of
/// silently running it count-only. The refusal names the set
/// switch; the requested detach still completes.
#[ignore = "privileged: rebuild refuses a semantic survivor over a set switch"]
#[test]
fn rebuild_refuses_semantic_survivor_over_a_set_switch_lp64() -> anyhow::Result<()> {
    use anyhow::Context as _;
    let mut rig = DowngradeTightLoopCell::build()?;
    let init = rig.provider_symbol_offset("C_Initialize")?;
    let open = rig.provider_symbol_offset("C_OpenSession")?;
    let (pins, plan) = rig.pin_and_plan(&[("C_Initialize", init), ("C_OpenSession", open)])?;
    let mut session = super::Session::start(
        &plan,
        &super::Scope::Pid(rig.child.id()),
        &pins,
        super::CapturePolicy::Allowlisted,
        None,
        None,
        None,
        super::BackendSelection::Multi,
    )?;
    anyhow::ensure!(
        session.attach_failures().is_empty(),
        "attach failures: {:?}",
        session.attach_failures()
    );
    anyhow::ensure!(session.has_slot_link(0) && session.has_slot_link(1));
    // Precondition: both slots share one multi group, so detaching
    // one member rebuilds the survivor.
    let grouped = session.links.iter().any(|link| {
        matches!(link, super::RegisteredLink::MultiUProbe { slots, .. }
                if slots.contains(&0) && slots.contains(&1))
    });
    anyhow::ensure!(grouped, "both slots must share one multi group");
    // White-box disputed state: a set cell under the retained
    // semantic survivor.
    {
        let switch = session
            .ebpf
            .map_mut("SLOT_COUNT_ONLY")
            .context("switch map")?;
        let mut gate = aya::maps::Array::<_, u32>::try_from(switch)?;
        gate.set(1, 1, 0)?;
        anyhow::ensure!(gate.get(&1, 0)? == 1, "the white-box write did not stick");
    }
    anyhow::ensure!(
        session
            .retained_static
            .get(&1)
            .is_some_and(|retained| retained.slot.descriptor_index != 0),
        "the survivor stays retained semantic"
    );
    // Detach one member: the survivor reattaches (pre-fix) or
    // refuses by name (fixed).
    let outcome = session.detach_slots(&plan.slots[0..1])?;
    anyhow::ensure!(
        outcome.rebuilt_groups == 1,
        "the partial detach must rebuild the group: {} groups, failures {:?}",
        outcome.rebuilt_groups,
        outcome.rebuild_failures
    );
    anyhow::ensure!(
        !session.has_slot_link(0),
        "the requested detach closed slot 0"
    );
    anyhow::ensure!(
        outcome
            .rebuild_failures
            .iter()
            .any(|(slot, reason)| *slot == 1 && reason.contains("count-only switch is set")),
        "the survivor must refuse over the set switch: {:?}",
        outcome.rebuild_failures
    );
    anyhow::ensure!(
        !session.has_slot_link(1),
        "the refused survivor opened no link"
    );
    eprintln!("rebuild: semantic survivor over a set switch refuses by name");
    rig.finish()?;
    Ok(())
}

/// Refused-commit composition, behavioral: a set switch under an
/// unchanged semantic retained entry — exactly what a refused
/// downgrade commit leaves behind (the cell write landed, the
/// read-back failed, `retained_static` untouched, identical to the
/// plan slot) — must dispute attested revalidation instead of
/// validating through the identical-entry fast path. The
/// white-box cell write stands in for the in-tree write whose
/// read-back failed; the retry then refuses `SwitchAlreadySet`
/// (the stuck slot can never re-downgrade), and the switched set
/// plus the switched-semantic refusal must reject the receipt.
#[ignore = "privileged: refused downgrade commit disputes identical-slot revalidation"]
#[test]
fn refused_downgrade_commit_disputes_identical_slot_revalidation_lp64() -> anyhow::Result<()> {
    use anyhow::Context as _;
    let mut rig = DowngradeTightLoopCell::build()?;
    let init = rig.provider_init_offset()?;
    let (pins, plan) = rig.pin_and_plan_semantic(&[init])?;
    let mut session = super::Session::start_armed(
        &plan,
        &super::Scope::Pid(rig.child.id()),
        &pins,
        super::CapturePolicy::Allowlisted,
        None,
        None,
        None,
        super::BackendSelection::Singles,
    )?;
    anyhow::ensure!(
        session.attach_failures().is_empty(),
        "attach failures: {:?}",
        session.attach_failures()
    );
    anyhow::ensure!(session.has_slot_link(0));
    // White-box normalization: the rig plans ownerless slots, but
    // an attested seal needs one unambiguous authorized owner per
    // semantic slot. Both the subset plan and the live retained
    // entry take the same owner, so the identical-entry premise
    // still holds exactly as the attach produced it.
    let owner = vec![crate::plan::ModuleId(0)];
    session
        .retained_static
        .get_mut(&0)
        .context("retained slot 0")?
        .slot
        .module_ids = owner.clone();
    let mut subset_plan = plan.clone();
    subset_plan.slots[0].module_ids = owner;
    let original = session
        .retained_static
        .get(&0)
        .context("retained slot 0")?
        .slot
        .clone();
    anyhow::ensure!(original.descriptor_index != 0, "the cell starts semantic");
    // Seal the live plan over the live pins: the seal-time strict
    // check proves the live state is coherent before the refusal.
    let slot = subset_plan.slots[0].clone();
    let subset = crate::inventory_semantics::AttestedSubset::scripted(
        subset_plan,
        pins.clone(),
        std::collections::BTreeMap::from([(
            slot.object,
            std::collections::BTreeSet::from([slot.index]),
        )]),
    );
    let domain = crate::attach::capture::NativeDomainId::mint();
    let attached = super::seal_attached_subset_with(
        subset,
        domain,
        super::CapturePolicy::Allowlisted,
        Ok(crate::kinds::DESCRIPTORS.to_vec()),
        &session.retained_static,
        &session.current_static_sides(),
        |id| pins.retain_inventory_target(id).ok(),
    )
    .map_err(|reason| anyhow::anyhow!("live seal refused: {reason:?}"))?;
    let revalidate = |session: &super::Session| {
        attached.validate_with(
            domain,
            super::CapturePolicy::Allowlisted,
            Ok(crate::kinds::DESCRIPTORS.to_vec()),
            &session.retained_static,
            &session.current_static_sides(),
            |id| pins.retain_inventory_target(id).ok(),
            &session.count_only_switched(&attached),
        )
    };
    anyhow::ensure!(
        session.count_only_switched(&attached).is_empty(),
        "no switch is set before the refusal"
    );
    anyhow::ensure!(
        revalidate(&session).is_ok(),
        "the coherent live state validates before the refusal"
    );
    // The refused-commit end state: cell=1, retained entry
    // identical to the plan slot. The direct map write stands in
    // for `downgrade_in_place`'s own write whose read-back failed.
    {
        let switch = session
            .ebpf
            .map_mut("SLOT_COUNT_ONLY")
            .context("switch map")?;
        let mut gate = aya::maps::Array::<_, u32>::try_from(switch)?;
        gate.set(0, 1, 0)?;
        anyhow::ensure!(gate.get(&0, 0)? == 1, "the white-box set did not stick");
    }
    let mut narrowed = original.clone();
    narrowed.descriptor_index = 0;
    narrowed.semantics = super::SlotSemantics::COUNT_ONLY;
    let outcome = session.downgrade_in_place(std::slice::from_ref(&narrowed));
    anyhow::ensure!(
        outcome.downgraded.is_empty()
            && outcome.refused == vec![(0, super::InPlaceDowngradeRefusal::SwitchAlreadySet)],
        "the retry refuses the set switch: {outcome:?}"
    );
    anyhow::ensure!(
        session
            .retained_static
            .get(&0)
            .is_some_and(|retained| retained.slot == original),
        "the refused downgrade left retained untouched"
    );
    anyhow::ensure!(
        session.count_only_switched(&attached) == std::collections::BTreeSet::from([0]),
        "the refused slot reads switched despite its identical entry"
    );
    anyhow::ensure!(
        revalidate(&session).is_err(),
        "a refused commit disputes attested revalidation"
    );
    eprintln!("refused commit: SwitchAlreadySet retry, switched names 0, revalidation refuses");
    rig.finish()?;
    Ok(())
}

/// Revival probe on Singles: slots never clear — Singles retires
/// logically and closes links only at the terminal detach, so reuse
/// would re-cookie a live link.
#[ignore = "privileged: real Detailed Session revival probe"]
#[test]
fn revival_probe_never_clears_a_singles_slot_lp64() -> anyhow::Result<()> {
    use std::collections::BTreeSet as Set;
    let cell = CollectedSessionCell::build()?;
    let init = cell.provider_init_offset()?;
    let (pins, plan) = cell.pin_and_plan(&[init])?;
    let mut session = super::Session::start(
        &plan,
        &super::Scope::Pid(cell.child.id()),
        &pins,
        super::CapturePolicy::Allowlisted,
        None,
        None,
        None,
        super::BackendSelection::Singles,
    )?;
    anyhow::ensure!(
        session.attach_failures().is_empty(),
        "attach failures: {:?}",
        session.attach_failures()
    );
    anyhow::ensure!(session.has_slot_link(0));
    let retired: Set<usize> = Set::from([0]);
    anyhow::ensure!(
        session.revival_detached(&retired).is_empty(),
        "live Singles links never clear"
    );
    session.detach_slots(&plan.slots)?;
    anyhow::ensure!(
        session.revival_detached(&retired).is_empty(),
        "Singles never clears, even past a logical detach"
    );
    eprintln!("retirement-cell singles: revival probe stayed empty");
    Ok(())
}

#[ignore = "privileged: real Detailed Session native retirement"]
#[test]
fn collected_retirement_singles_session_defers_close_to_terminal_detach_lp64() -> anyhow::Result<()>
{
    let cell = CollectedSessionCell::build()?;
    let init = cell.provider_init_offset()?;
    let (pins, plan) = cell.pin_and_plan(&[init])?;
    let mut session = super::Session::start(
        &plan,
        &super::Scope::Pid(cell.child.id()),
        &pins,
        super::CapturePolicy::Allowlisted,
        None,
        None,
        None,
        super::BackendSelection::Singles,
    )?;
    anyhow::ensure!(
        session.attach_failures().is_empty(),
        "attach failures: {:?}",
        session.attach_failures()
    );
    anyhow::ensure!(session.has_slot_link(0));
    let _q = collected_cell_stop_to_q(&mut session)?;
    anyhow::ensure!(session.mutation_stopped());
    anyhow::ensure!(!session.collected_retirement_is_physical());
    // No native retirement runs at Q on Singles: the removed link stays
    // in Session.links until the joined terminal detach closes it.
    anyhow::ensure!(session.has_slot_link(0));
    anyhow::ensure!(collected_cell_released(&session) == 0);
    eprintln!("retirement-cell singles: link stays past Q");
    session.detach_producers_driven(|| false, &mut Vec::new())?;
    anyhow::ensure!(session.producers_detached);
    anyhow::ensure!(!session.has_slot_link(0));
    session.mint_native_completion()?;
    eprintln!("retirement-cell singles: terminal detach closed it and minted");
    Ok(())
}

#[ignore = "privileged: real Detailed Session native retirement"]
#[test]
fn collected_partial_group_real_session_guards_refuse_until_terminal_lp64() -> anyhow::Result<()> {
    let cell = CollectedSessionCell::build()?;
    let init = cell.provider_init_offset()?;
    // Two endpoints, one provider file: one shared Multi group.
    let (pins, plan) = cell.pin_and_plan(&[init, init + 1])?;
    let mut session = super::Session::start(
        &plan,
        &super::Scope::Pid(cell.child.id()),
        &pins,
        super::CapturePolicy::Allowlisted,
        None,
        None,
        None,
        super::BackendSelection::Multi,
    )?;
    anyhow::ensure!(
        session.attach_failures().is_empty(),
        "attach failures: {:?}",
        session.attach_failures()
    );
    anyhow::ensure!(session.backend_fallback().is_none());
    // The group is really shared: every link covering slot 0 also covers
    // slot 1, on both the entry and the return side.
    let covering: Vec<&super::RegisteredLink> = session
        .links
        .iter()
        .filter(|link| link.slots().contains(&0))
        .collect();
    anyhow::ensure!(covering.len() == 2, "entry and return links");
    for link in &covering {
        anyhow::ensure!(
            link.slots() == [0, 1],
            "the group is shared: {:?}",
            link.slots()
        );
    }
    let programs: std::collections::BTreeSet<&str> = covering
        .iter()
        .filter_map(|link| match link {
            super::RegisteredLink::MultiUProbe { program, .. } => Some(*program),
            _ => None,
        })
        .collect();
    anyhow::ensure!(programs.len() == 2, "two Multi sides: {programs:?}");
    let q = collected_cell_stop_to_q(&mut session)?;
    anyhow::ensure!(session.collected_retirement_is_physical());
    // Remove slot 0 only: a strict partial-group subset at Q.
    let pool = collected_cell_pool();
    let reserve = pool.reserver();
    let mut input = Some(collected_cell_input(
        vec![plan.slots[0].clone()],
        reserve
            .reserve(64 * 1024)
            .expect("test pool pays the small removal input"),
    ));
    let split = loop {
        match session.defer_collected_partial_groups(&q, &mut input, &reserve, 1)? {
            super::DeferralProgress::Yielded | super::DeferralProgress::Scanning => {}
            super::DeferralProgress::Split { whole, deferred } => break (whole, deferred),
            super::DeferralProgress::NoPartial(_) => {
                anyhow::bail!("a strict subset must defer, not pass through")
            }
        }
    };
    anyhow::ensure!(!split.1.registrations().is_empty());
    anyhow::ensure!(
        session.deferred_group_slots == std::collections::BTreeSet::from([0]),
        "slot 0 is deferred: {:?}",
        session.deferred_group_slots
    );
    anyhow::ensure!(session.has_slot_link(0) && session.has_slot_link(1));
    // Selective mutation refuses while the slot is deferred.
    let detach_error = session
        .detach_slots_with_ended(&[plan.slots[1].clone()], None, false)
        .unwrap_err();
    anyhow::ensure!(
        detach_error
            .to_string()
            .contains("collected group deferral"),
        "detach names the deferral: {detach_error:?}"
    );
    let attach_error = session
        .attach_targets(&[plan.slots[1].clone()], &pins, &BTreeSet::new())
        .unwrap_err();
    eprintln!("retirement-cell partial: attach refuses while deferred: {attach_error:?}");
    drop(split);
    // The terminal owned detach closes both members and mints: the mint
    // proves the deferred slot was terminally submitted.
    session.detach_producers_driven(|| false, &mut Vec::new())?;
    anyhow::ensure!(session.producers_detached);
    anyhow::ensure!(
        session.submitted_terminal_slots.contains(&0),
        "the deferred slot was terminally submitted: {:?}",
        session.submitted_terminal_slots
    );
    anyhow::ensure!(!session.has_slot_link(0) && !session.has_slot_link(1));
    session.mint_native_completion()?;
    eprintln!("retirement-cell partial: terminal detach closed both and minted");
    Ok(())
}

#[test]
fn bpf_loop_probe_classification_proves_absence_or_defers() {
    use std::io;
    let os = io::Error::from_raw_os_error;
    // A loaded probe proves availability, even if the control failed.
    for control in [Ok(()), Err(os(libc::EPERM))] {
        assert_eq!(
            classify_bpf_loop_probe(&control, &Ok(())),
            BpfLoopVerdict::Available
        );
    }
    // Control loads but the probe is rejected: absence proven.
    match classify_bpf_loop_probe(&Ok(()), &Err(os(libc::EINVAL))) {
        BpfLoopVerdict::Unavailable(detail) => {
            assert!(detail.contains("helper 181"), "{detail}");
            assert!(detail.contains("5.17"), "{detail}");
        }
        verdict => panic!("expected Unavailable, got {verdict:?}"),
    }
    // Control loads but the probe fails unexpectedly: defer, never claim.
    match classify_bpf_loop_probe(&Ok(()), &Err(os(libc::EPERM))) {
        BpfLoopVerdict::Unknown(detail) => assert!(detail.contains("unexpectedly"), "{detail}"),
        verdict => panic!("expected Unknown, got {verdict:?}"),
    }
    // A failed control proves nothing about the kernel either way.
    for errno in [libc::EPERM, libc::EACCES, libc::ENOSYS] {
        match classify_bpf_loop_probe(&Err(os(errno)), &Err(os(libc::EINVAL))) {
            BpfLoopVerdict::Unknown(detail) => assert!(detail.contains("unproven"), "{detail}"),
            verdict => panic!("expected Unknown for errno {errno}, got {verdict:?}"),
        }
    }
}

#[test]
fn bpf_loop_probe_loader_reaches_the_kernel() {
    // Privileged lane: loads and drops. Anywhere else the kernel still
    // answers (EPERM/ENOSYS/...); only local validation would surface a
    // non-OS error, and there is none on this path.
    for (insns, name) in [
        (&BPF_LOOP_CONTROL_INSNS[..], BPF_LOOP_CONTROL_NAME),
        (&BPF_LOOP_PROBE_INSNS[..], BPF_LOOP_PROBE_NAME),
    ] {
        match bpf_loop_prog_load(insns, name) {
            Ok(_) => {}
            Err(error) => assert!(
                error.raw_os_error().is_some(),
                "{name} load must reach the kernel: {error}"
            ),
        }
    }
}

/// Real verifier log for the bare `call 181` probe on a kernel that
/// knows the helper (dev-host capture, load errno EACCES): the verifier
/// names `bpf_loop#181`, then rejects the uninitialized call registers.
const BPF_LOOP_LOG_HELPER_RESOLVED: &str = "0: R1=ctx() R10=fp0\n\
         0: (85) call bpf_loop#181\n\
         R2 !read_ok\n\
         processed 1 insns (limit 1000000) max_states_per_insn 0 total_states 1 peak_states 1 mark_read 0\n";
/// Real verifier log for the same probe on a kernel without the helper
/// (5.15.221 capture, load errno EINVAL): the call target stays unknown.
const BPF_LOOP_LOG_HELPER_UNKNOWN: &str = "0: (85) call unknown#181\n\
         invalid func unknown#181\n\
         processed 1 insns (limit 1000000) max_states_per_insn 0 total_states 0 peak_states 0 mark_read 0\n";

#[test]
fn bpf_loop_probe_bytes_are_call_181_then_exit() {
    // The helper-identity probe: `call 181; exit`, two instructions.
    assert_eq!(BPF_LOOP_PROBE_INSNS.len(), 16);
    assert_eq!(
        &BPF_LOOP_PROBE_INSNS[..],
        &[
            0x85, 0x00, 0x00, 0x00, 0xb5, 0x00, 0x00, 0x00, // call 181
            0x95, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // exit
        ]
    );
    assert_eq!(BPF_LOOP_CONTROL_INSNS.len(), 16);
    assert_eq!(BPF_LOOP_CONTROL_INSNS[0], 0xb7, "MOV64_IMM r0, 0");
    assert_eq!(BPF_LOOP_CONTROL_INSNS[8], 0x95, "EXIT");
    for name in [BPF_LOOP_PROBE_NAME, BPF_LOOP_CONTROL_NAME] {
        assert!(name.len() < 16);
        assert!(
            name.bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'.'),
            "kernel object-name charset: {name}"
        );
    }
    assert_eq!(size_of::<BpfLoopProgAttr>(), 152);
    assert_eq!(
        std::mem::offset_of!(BpfLoopProgAttr, expected_attach_type),
        68
    );
    assert_eq!(std::mem::offset_of!(BpfLoopProgAttr, prog_btf_fd), 72);
    // UAPI numbers (linux/bpf.h): PROG_LOAD is 5, KPROBE is 2.
    assert_eq!(BPF_PROG_LOAD, 5);
    assert_eq!(BPF_PROG_TYPE_KPROBE, 2);
}

#[test]
fn bpf_loop_probe_log_words_grant_presence_on_resolved_helper() {
    use std::io;
    let os = io::Error::from_raw_os_error;
    // A loaded probe proves availability outright, whatever the log says.
    for log in ["", BPF_LOOP_LOG_HELPER_UNKNOWN] {
        for control in [Ok(()), Err(os(libc::EPERM))] {
            assert_eq!(
                classify_bpf_loop_probe_with_log(&control, &Ok(()), log),
                BpfLoopVerdict::Available
            );
        }
    }
    // The real 7.0 capture: EACCES, but the verifier named bpf_loop#181,
    // so the kernel resolved the helper.
    match classify_bpf_loop_probe_with_log(
        &Ok(()),
        &Err(os(libc::EACCES)),
        BPF_LOOP_LOG_HELPER_RESOLVED,
    ) {
        BpfLoopVerdict::Available => {}
        verdict => panic!("resolved-helper log must prove Available, got {verdict:?}"),
    }
    // The helper name without `invalid func` proves presence whatever
    // errno the bare call drew.
    for errno in [libc::EPERM, libc::EINVAL, libc::E2BIG] {
        match classify_bpf_loop_probe_with_log(
            &Ok(()),
            &Err(os(errno)),
            BPF_LOOP_LOG_HELPER_RESOLVED,
        ) {
            BpfLoopVerdict::Available => {}
            verdict => {
                panic!("errno {errno} must not hide a resolved helper, got {verdict:?}")
            }
        }
    }
}

#[test]
fn bpf_loop_probe_log_words_prove_absence_only_on_invalid_func_with_control() {
    use std::io;
    let os = io::Error::from_raw_os_error;
    // The errno alone never proves absence: an empty log defers even for
    // EINVAL with a loaded control.
    match classify_bpf_loop_probe_with_log(&Ok(()), &Err(os(libc::EINVAL)), "") {
        BpfLoopVerdict::Unknown(detail) => assert!(detail.contains("unexpectedly"), "{detail}"),
        verdict => panic!("errno without log words must defer, got {verdict:?}"),
    }
    // The real 5.15 capture: `invalid func` with a loaded control proves
    // the kernel cannot run counter bank objects. The detail keeps the
    // refusal wording; the raw log never surfaces.
    match classify_bpf_loop_probe_with_log(
        &Ok(()),
        &Err(os(libc::EINVAL)),
        BPF_LOOP_LOG_HELPER_UNKNOWN,
    ) {
        BpfLoopVerdict::Unavailable(detail) => {
            assert!(detail.contains("helper 181"), "{detail}");
            assert!(detail.contains("5.17"), "{detail}");
            assert!(!detail.contains("unknown#181"), "{detail}");
            assert!(!detail.contains("processed 1 insns"), "{detail}");
            assert!(!detail.contains('\n'), "{detail}");
        }
        verdict => panic!("invalid-func log must prove Unavailable, got {verdict:?}"),
    }
    // The log words dominate the errno: `invalid func` refuses even when
    // the bare call drew something other than EINVAL.
    match classify_bpf_loop_probe_with_log(
        &Ok(()),
        &Err(os(libc::EACCES)),
        BPF_LOOP_LOG_HELPER_UNKNOWN,
    ) {
        BpfLoopVerdict::Unavailable(detail) => {
            assert!(detail.contains("helper 181"), "{detail}")
        }
        verdict => panic!("invalid-func log must refuse whatever the errno, got {verdict:?}"),
    }
    // `invalid func` proves nothing when the control itself failed:
    // privilege or the environment refused, not the kernel.
    for errno in [libc::EPERM, libc::EACCES, libc::ENOSYS] {
        match classify_bpf_loop_probe_with_log(
            &Err(os(errno)),
            &Err(os(libc::EINVAL)),
            BPF_LOOP_LOG_HELPER_UNKNOWN,
        ) {
            BpfLoopVerdict::Unknown(detail) => assert!(detail.contains("unproven"), "{detail}"),
            verdict => panic!("errno {errno} control failure must defer, got {verdict:?}"),
        }
    }
}

#[test]
fn bpf_loop_probe_log_words_defer_without_proof() {
    use std::io;
    let os = io::Error::from_raw_os_error;
    // A truncated log proves nothing, even for EINVAL with a loaded
    // control.
    match classify_bpf_loop_probe_with_log(
        &Ok(()),
        &Err(os(libc::EINVAL)),
        "0: R1=ctx() R10=fp0\n0: (85) call ",
    ) {
        BpfLoopVerdict::Unknown(detail) => assert!(detail.contains("unexpectedly"), "{detail}"),
        verdict => panic!("truncated log must defer, got {verdict:?}"),
    }
    // Unrecognized words defer as well; the detail stays a finite
    // sentence over the errno, never the raw log.
    match classify_bpf_loop_probe_with_log(
        &Ok(()),
        &Err(os(libc::EACCES)),
        "some future verifier wording without either marker\n",
    ) {
        BpfLoopVerdict::Unknown(detail) => {
            assert!(detail.contains("unexpectedly"), "{detail}");
            assert!(!detail.contains("marker"), "{detail}");
            assert!(!detail.contains('\n'), "{detail}");
        }
        verdict => panic!("unrecognized log must defer, got {verdict:?}"),
    }
    // A failed control defers whatever the probe drew, with no log at all.
    for errno in [libc::EPERM, libc::EACCES] {
        match classify_bpf_loop_probe_with_log(&Err(os(errno)), &Err(os(errno)), "") {
            BpfLoopVerdict::Unknown(detail) => assert!(detail.contains("unproven"), "{detail}"),
            verdict => panic!("errno {errno} control failure must defer, got {verdict:?}"),
        }
    }
    // `invalid func` wins over a named helper: a log carrying both still
    // refuses when the control loaded.
    match classify_bpf_loop_probe_with_log(
        &Ok(()),
        &Err(os(libc::EINVAL)),
        "0: (85) call bpf_loop#181\ninvalid func bpf_loop#181\n",
    ) {
        BpfLoopVerdict::Unavailable(detail) => {
            assert!(detail.contains("helper 181"), "{detail}")
        }
        verdict => panic!("invalid func must win over a named helper, got {verdict:?}"),
    }
}

#[test]
fn bpf_loop_probe_log_words_defer_on_program_type_refusal() {
    use std::io;
    let os = io::Error::from_raw_os_error;
    // A kernel that knows helper 181 but forbids it for this program
    // type names `bpf_loop#181` (from its static helper table) and
    // refuses in the same log: `unknown func` on v5.17-v6.6,
    // `cannot use helper` on v6.12. The name alone must not prove
    // availability; both wordings defer to the real load, which
    // rejects loudly if the helper is truly unusable.
    for log in [
        "0: (85) call bpf_loop#181\nunknown func bpf_loop#181\n",
        "0: (85) call bpf_loop#181\nprogram of this type cannot use helper bpf_loop#181\n",
    ] {
        match classify_bpf_loop_probe_with_log(&Ok(()), &Err(os(libc::EINVAL)), log) {
            BpfLoopVerdict::Unknown(detail) => {
                assert!(detail.contains("unexpectedly"), "{detail}");
                assert!(!detail.contains("unknown func"), "{detail}");
                assert!(!detail.contains("cannot use helper"), "{detail}");
                assert!(!detail.contains('\n'), "{detail}");
            }
            verdict => panic!("program-type refusal must defer, got {verdict:?} for {log:?}"),
        }
    }
}

/// Live helper-identity verdict: where the running kernel predates 5.17
/// the real probe must prove Unavailable, elsewhere Available. Requires
/// BPF privilege; the running kernel only picks the expected verdict,
/// never the verdict itself. A vendor backport can make this
/// version-keyed expectation false-fail; product code never reads the
/// version and takes the fast path wherever the probe proves the helper.
#[test]
#[ignore = "requires BPF privilege; asserts the live helper-181 verdict"]
fn bpf_loop_probe_reports_helper_presence_on_live_kernel() {
    let release = std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .expect("read the running kernel release");
    let release = release.trim();
    let (major, minor) =
        crate::doctor::parse_major_minor(release).expect("parse the running kernel release");
    let modern = (major, minor) >= (5, 17);
    match kernel_bpf_loop_probe() {
        BpfLoopVerdict::Available => {
            assert!(modern, "helper 181 resolved below 5.17 ({release})")
        }
        BpfLoopVerdict::Unavailable(detail) => {
            assert!(!modern, "helper 181 missing on {release}: {detail}")
        }
        BpfLoopVerdict::Unknown(detail) => {
            panic!("live probe needs BPF privilege, got Unknown: {detail}")
        }
    }
}

/// The seal-linkage predicate links only the actually loaded journal
/// pair: both roots present. Extra programs never unlink a present pair
/// (object validity is the inventory seams' job, not the predicate's),
/// while ordinary and empty inventories stay unlinked.
#[test]
fn journal_pair_present_links_only_the_loaded_pair() {
    use super::journal_pair_present;
    use std::collections::BTreeSet;
    assert!(journal_pair_present(&BTreeSet::from([
        "p11_entry_journal",
        "p11_return_journal",
    ])));
    assert!(journal_pair_present(&BTreeSet::from([
        "p11_entry_journal",
        "p11_return_journal",
        "p11_entry",
        "task_newtask",
    ])));
    assert!(!journal_pair_present(&BTreeSet::from([
        "p11_entry",
        "p11_return",
    ])));
    assert!(!journal_pair_present(&BTreeSet::new()));
}

/// The predicate over real object inventories: the ordinary embedded
/// object carries no journal root, so a seal over it derives unlinked;
/// the production journal object carries both roots, so a seal over it
/// derives linked. Omitted-object builds assert the omission and skip
/// (the scripted twin above pins the predicate either way).
#[test]
fn seal_derivation_reads_real_object_inventories() {
    use super::journal_pair_present;
    use std::collections::BTreeSet;
    let ordinary = aya_obj::Object::parse(crate::EBPF_OBJECT).expect("ordinary bytes parse");
    let names: BTreeSet<&str> = ordinary.programs.keys().map(String::as_str).collect();
    assert!(names.contains("p11_entry") && names.contains("p11_return"));
    assert!(
        !journal_pair_present(&names),
        "no journal pair seals unlinked"
    );
    if env!("P11SCOPE_JOURNAL_ENABLED") != "1" {
        assert_eq!(env!("P11SCOPE_JOURNAL_OUTPUTS"), "");
        return;
    }
    let journal =
        aya_obj::Object::parse(super::journal::journal_object()).expect("journal bytes parse");
    let names: BTreeSet<&str> = journal.programs.keys().map(String::as_str).collect();
    assert!(
        journal_pair_present(&names),
        "the loaded journal pair seals linked"
    );
}

/// Partial attach seals unlinked, either root missing: the derivation
/// side of the partial-attach twin. Naming the missing root stays the
/// inventory seams' job (covered beside this test).
#[test]
fn journal_pair_present_requires_both_roots() {
    use super::journal_pair_present;
    use std::collections::BTreeSet;
    for present in ["p11_entry_journal", "p11_return_journal"] {
        assert!(
            !journal_pair_present(&BTreeSet::from([present])),
            "{present} alone must not link"
        );
    }
}

/// The reason side of the partial-attach twin, entry-missing direction:
/// planting only the return root names the missing entry root. (The
/// return-missing direction is pinned by 6.06a's
/// `journal_flavor_refuses_pair_missing_from_inventory`; the
/// production-bytes twin covers both directions when built.)
#[test]
fn missing_journal_entry_root_is_named() {
    let mut one = aya_obj::Object::parse(crate::EBPF_OBJECT).expect("ordinary bytes parse");
    let program = one
        .programs
        .values()
        .next()
        .expect("ordinary bytes carry programs")
        .clone();
    one.programs
        .insert("p11_return_journal".to_string(), program);
    let error = super::journal::journal_flavor_from_parsed(&one).unwrap_err();
    let text = format!("{error:#}");
    assert!(
        text.contains("missing journal roots p11_entry_journal"),
        "{text}"
    );
}

/// The one production seal derives its linkage from the actually loaded
/// journal pair: both roots present links, anything less seals unlinked.
/// A literal or copied flag must not create production authority; the
/// live BPF seal needs privilege, so this pins the derivation call (plus
/// the construction counts and fences) in the production sealer instead.
#[test]
fn production_seal_derives_journal_linkage() {
    let production = crate::test_support::split_sources::production("src/attach.rs");
    let start = production
        .find("pub(crate) fn seal_attached_subset_native(")
        .expect("production sealer present");
    let end = production[start..]
        .find("impl AttachedSemanticSet {")
        .expect("attachment impl follows the production sealer");
    let body = &production[start..start + end];
    assert!(
        body.contains("journal_pair_present("),
        "production seal must derive linkage from the loaded pair"
    );
    assert!(
        !body.contains("journal_linked: false"),
        "production seal must not carry an unlinked literal"
    );
    assert!(
        !body.contains("journal_linked: true"),
        "production seal must never mark the attachment journal-linked"
    );
    // The one production seal: this sealer holds one attachment
    // construction, and the file holds exactly one more, inside the
    // fenced test sealer. (The definition, impl headers and the
    // resealer's destructuring `let` use other shapes.)
    assert_eq!(
        body.matches("= AttachedSemanticSet {").count(),
        1,
        "the production sealer builds the attachment once"
    );
    assert_eq!(
        production.matches("= AttachedSemanticSet {").count(),
        2,
        "no second attachment construction may appear"
    );
    let fence = production
        .find("pub(crate) fn seal_attached_subset_with(")
        .expect("test sealer present");
    let gate_line = production[..fence].lines().next_back().unwrap_or("");
    assert_eq!(gate_line, "#[cfg(test)]", "test sealer stays fenced");
    let mut constructions = production.match_indices("= AttachedSemanticSet {");
    let (first, _) = constructions.next().expect("first construction present");
    let (second, _) = constructions.next().expect("second construction present");
    assert!(
        (first >= start && first < start + end) || (second >= start && second < start + end),
        "one construction is the production seal"
    );
    let with_end = production[fence..]
        .find("pub(crate) fn seal_test_attachment(")
        .expect("next root sealer follows the test sealer");
    assert!(
        (first >= fence && first < fence + with_end)
            || (second >= fence && second < fence + with_end),
        "the other construction is the fenced test seal"
    );
    // Neither attachment impl block builds `Self`: construction
    // happens only in the two sealers above.
    for (open, close, anchor) in [
        (
            "impl AttachedSemanticSet {",
            "/// One Session's retained drain producers",
            "fn journal_linked(",
        ),
        (
            "impl AttachedSemanticSet {\n    pub(super) fn validate_with(",
            "pub(crate) const SHARED_SCOPE_DISCOVERY_BYTES",
            "fn validate_with(",
        ),
    ] {
        let impl_start = production
            .find(open)
            .unwrap_or_else(|| panic!("{anchor} impl present"));
        let impl_end = production[impl_start..]
            .find(close)
            .unwrap_or_else(|| panic!("next item follows the {anchor} impl"));
        let impl_body = &production[impl_start..impl_start + impl_end];
        assert!(
            impl_body.contains(anchor),
            "impl slice covers the {anchor} impl"
        );
        assert!(
            !impl_body.contains("Self {"),
            "the {anchor} impl builds no attachment"
        );
    }
}

/// The only production `SessionDrainProducers` constructor derives its
/// linkage from the Session's retained sealed fact: a sealed attachment
/// carries its derived linkage to the drain, while a never-sealed
/// session drains unlinked. The live guard reads this flag (via
/// `AttestedSemanticLane::initialize_joint` and `prepare_joint_births`),
/// so a literal here would install Joint feeds on wedged lanes; the live
/// drain needs privilege, so this pins the derivation (plus the
/// constructor counts and fences) in the production drain instead.
#[test]
fn production_drain_derives_journal_linkage() {
    let production = crate::test_support::split_sources::production("src/attach.rs");
    let start = production
        .find("pub(crate) fn drain_producers(")
        .expect("production drain present");
    let end = production[start..]
        .find("pub fn event_drain(")
        .expect("next drain follows the producers drain");
    let body = &production[start..start + end];
    assert!(
        body.contains("self.sealed_journal_linked"),
        "production producers must derive linkage from the retained sealed fact"
    );
    assert!(
        !body.contains("journal_linked: false"),
        "production producers must not carry an unlinked literal"
    );
    assert!(
        !body.contains("journal_linked: true"),
        "production producers must never mark the lane journal-linked"
    );
    // The one production constructor: besides the struct definition
    // and its impl header, the only `SessionDrainProducers {` site is
    // this drain. The `Self`-form test pairs sit below, fenced.
    assert!(
        production.contains("pub(crate) struct SessionDrainProducers {"),
        "producers definition present"
    );
    assert!(
        production.contains("impl SessionDrainProducers {"),
        "producers impl present"
    );
    assert!(
        body.contains("SessionDrainProducers {"),
        "the drain builds through the one production constructor"
    );
    assert_eq!(
        production.matches("SessionDrainProducers {").count(),
        3,
        "no second production producers constructor may appear"
    );
    // Every `Self`-form constructor in the producers impl is fenced:
    // one `#[cfg(test)]` per `Self` literal (the linked and unlinked
    // test pairs, discounting their `-> Self` signatures). A
    // production `Self` constructor would break the balance; a fenced
    // test one keeps it.
    let impl_start = production
        .find("impl SessionDrainProducers {")
        .expect("producers impl present");
    let impl_end = production[impl_start..]
        .find("pub(super) fn journal_pair_present(")
        .expect("next item follows the producers impl");
    let impl_body = &production[impl_start..impl_start + impl_end];
    assert!(
        impl_body.contains("fn test_pair(") && impl_body.contains("fn test_pair_unlinked("),
        "impl slice covers both test pairs"
    );
    let literals = impl_body.matches("Self {").count() - impl_body.matches("-> Self {").count();
    assert_eq!(
        literals,
        impl_body.matches("#[cfg(test)]").count(),
        "every Self-form producers constructor is test-fenced"
    );
    assert!(
        literals >= 2,
        "both test pairs still construct through Self"
    );
}

use std::collections::BTreeSet;

/// Attested provider scene for the production seal-to-drain twins: a
/// genuinely attested two-slot subset over a pinned provider copy, with
/// the retained/static sides the production seal validates. The
/// scheduling/retention construction mirrors `seal_test_attachment`
/// (real attach scheduling, only link I/O scripted); the seal itself
/// goes through the production core, never the test sealer.
struct SealDrainScene {
    _dir: tempfile::TempDir,
    subset: crate::inventory_semantics::AttestedSubset,
    pins: crate::discovery::identity::PinnedObjects,
    domain: crate::attach::capture::NativeDomainId,
    retained: BTreeMap<u32, super::RetainedStaticTarget>,
    owned: BTreeSet<super::StaticEndpoint>,
}

impl SealDrainScene {
    fn attest() -> Self {
        use p11scope_manifest::identity::{inspect_file, mapping_file_key, open_object};
        use p11scope_manifest::manifest::*;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("provider.so");
        std::fs::copy("/bin/true", &path).unwrap();
        let file = open_object(&path).unwrap();
        let inspected = inspect_file(&file).unwrap();
        let mapping = mapping_file_key(&file).unwrap();
        let start = inspected
            .executable_ranges
            .iter()
            .find(|(a, b)| b - a > 2)
            .unwrap()
            .0;
        let offsets = [start, start + 1];
        let functions =
            match pkcs11_module::tables_for(pkcs11_module::Surface::LegacyFunctionList {
                version: cryptoki_sys::CK_VERSION {
                    major: 2,
                    minor: 40,
                },
            }) {
                pkcs11_module::TableSet::Walk(spans) => spans
                    .iter()
                    .flat_map(|span| span.fields())
                    .map(|field| {
                        let resolution = match field.name {
                            "C_SignInit" => Resolution::Resolved {
                                object: 0,
                                file_offset: offsets[0],
                            },
                            "C_Sign" => Resolution::Resolved {
                                object: 0,
                                file_offset: offsets[1],
                            },
                            _ => Resolution::NullPointer,
                        };
                        FunctionRecord {
                            name: field.name.into(),
                            resolution,
                        }
                    })
                    .collect(),
                _ => panic!("2.40 is a full standard table"),
            };
        let path = path.to_str().unwrap().to_string();
        let manifest = Manifest {
            schema: SCHEMA.into(),
            module_path: path.clone(),
            objects: vec![ObjectRecord {
                id: 0,
                path: path.clone(),
                identity: inspected.identity.clone(),
            }],
            provenance_objects: vec![ProvenanceObject {
                path,
                device_major: mapping.device_major,
                device_minor: mapping.device_minor,
                inode: mapping.inode,
                identity: inspected.identity,
            }],
            interface_list: Acquisition::Absent,
            surfaces: vec![SurfaceRecord {
                source: SurfaceSource::LegacyFunctionList,
                acquisition: Acquisition::Ok,
                version: Some(Version {
                    major: 2,
                    minor: 40,
                }),
                walk: WalkOutcome::Full,
                functions,
            }],
            vendor_interfaces: Vec::new(),
            alias_groups: Vec::new(),
            selection_evidence: Default::default(),
            getters: Vec::new(),
        };
        assert!(crate::manifest_input::validate_structure(&manifest).is_empty());
        let pinning = crate::discovery::identity::pin_manifest_objects_deferred(&manifest).unwrap();
        assert!(pinning.stale.is_empty());
        let pins = pinning.pins;
        let operator = dir.path().join("operator-input.json");
        std::fs::write(&operator, serde_json::to_vec(&manifest).unwrap()).unwrap();
        let mut engine =
            crate::discovery::engine::inventory_coordinator::semantics::engine_for_test(
                Vec::new(),
                Vec::new(),
                pins.clone(),
            );
        let prepared =
            crate::discovery::engine::inventory_coordinator::semantics::prepare_attested_subset(
                &mut engine,
                std::slice::from_ref(&operator),
            );
        let subset = prepared.subset.expect("nonempty validated operator subset");
        assert_eq!(subset.plan().slots.len(), 2);
        let domain = crate::attach::capture::NativeDomainId::mint();
        let outcome = super::attach_targets_with(
            subset.plan().slots.as_slice(),
            super::CapturePolicy::Allowlisted,
            false,
            |slot| Ok(subset.pins().abi_for(slot.object).unwrap()),
            |_, _, _| Ok(()),
            |_| Some(1),
        )
        .unwrap();
        let targets = subset
            .plan()
            .slots
            .iter()
            .map(|slot| {
                (
                    slot.index,
                    (
                        subset.pins().attach_path_for(slot.object).unwrap(),
                        subset.pins().abi_for(slot.object).unwrap(),
                    ),
                )
            })
            .collect();
        let mut retained = BTreeMap::new();
        super::retain_from_successful(
            &mut retained,
            &subset.plan().slots,
            &targets,
            &outcome.successful,
        );
        let owned = outcome.successful;
        Self {
            _dir: dir,
            subset,
            pins,
            domain,
            retained,
            owned,
        }
    }

    /// Split the scene for factory twins: the attested subset plus
    /// the tempdir that must outlive the start (pins reference it).
    fn into_subset(
        self,
    ) -> (
        crate::inventory_semantics::AttestedSubset,
        tempfile::TempDir,
    ) {
        let Self { _dir, subset, .. } = self;
        (subset, _dir)
    }

    /// Seal through the production core over `programs` with a scripted
    /// mint. Only the loaded-inventory read and the attach-cell mint are
    /// substituted native I/O; validation, linkage derivation and
    /// construction are production.
    fn seal(
        self,
        programs: &BTreeSet<&str>,
        mint: impl FnOnce() -> anyhow::Result<u64>,
    ) -> std::result::Result<super::AttachedSemanticSet, SemanticRefusal> {
        let Self {
            subset,
            pins,
            domain,
            retained,
            owned,
            _dir: _,
        } = self;
        super::seal_attached_subset_from_programs(
            subset,
            domain,
            super::CapturePolicy::Allowlisted,
            Ok(crate::kinds::DESCRIPTORS.to_vec()),
            &retained,
            &owned,
            |id| pins.retain_inventory_target(id).ok(),
            programs,
            mint,
        )
    }

    /// Seal through the production core with scripted seal inputs, for
    /// the refusal twin: the descriptors/policy refusal still reaches
    /// production validation before any mint.
    fn seal_with_inputs(
        self,
        programs: &BTreeSet<&str>,
        policy: super::CapturePolicy,
        descriptors: anyhow::Result<Vec<super::SlotSemantics>>,
        mint: impl FnOnce() -> anyhow::Result<u64>,
    ) -> std::result::Result<super::AttachedSemanticSet, SemanticRefusal> {
        let Self {
            subset,
            pins,
            domain,
            retained,
            owned,
            _dir: _,
        } = self;
        super::seal_attached_subset_from_programs(
            subset,
            domain,
            policy,
            descriptors,
            &retained,
            &owned,
            |id| pins.retain_inventory_target(id).ok(),
            programs,
            mint,
        )
    }
}

/// Linked seal drains linked: the production core seals linked over a
/// loaded inventory carrying both journal roots, retention keeps the
/// sealed fact, and the production drain derivation returns linked. The
/// sealed generation observes the scripted mint exactly once.
#[test]
fn sealed_journal_pair_drains_linked() {
    let scene = SealDrainScene::attest();
    let programs = BTreeSet::from([
        "p11_entry",
        "p11_return",
        "p11_entry_journal",
        "p11_return_journal",
        "task_newtask",
    ]);
    let minted = std::cell::Cell::new(0u32);
    let attached = scene
        .seal(&programs, || {
            minted.set(minted.get() + 1);
            Ok(41)
        })
        .expect("a valid subset seals");
    assert!(
        attached.journal_linked(),
        "the loaded journal pair seals linked"
    );
    assert_eq!(
        attached.generation(),
        41,
        "the seal observes the scripted mint"
    );
    assert_eq!(minted.get(), 1, "one successful seal mints once");
    let mut cell = None;
    super::retain_sealed_linkage(&mut cell, &attached);
    assert_eq!(cell, Some(true), "retention keeps the sealed fact");
    assert!(
        super::drain_linkage_from_sealed(cell),
        "the sealed journal pair drains linked"
    );
}

/// Preflight-only twin: a present journal pair never widens the
/// seal guards. Even with both journal roots in the loaded
/// inventory, a non-allowlisted (forced) activation policy refuses
/// at production validation before any mint, so doctor-reported
/// availability can never become seal authority on its own.
#[test]
fn journal_pair_presence_never_bypasses_seal_guards() {
    let programs = BTreeSet::from([
        "p11_entry",
        "p11_return",
        "p11_entry_journal",
        "p11_return_journal",
        "task_newtask",
    ]);
    for policy in [
        super::CapturePolicy::AggregateOnly,
        super::CapturePolicy::UnsafeUnvalidatedMetadata,
    ] {
        let scene = SealDrainScene::attest();
        let minted = std::cell::Cell::new(0u32);
        let refused = scene.seal_with_inputs(
            &programs,
            policy,
            Ok(crate::kinds::DESCRIPTORS.to_vec()),
            || {
                minted.set(minted.get() + 1);
                Ok(41)
            },
        );
        assert!(
            matches!(
                refused,
                Err(SemanticRefusal::Attachment(
                    crate::inventory_semantics::AttachmentSite::SealDomainPolicy
                ))
            ),
            "forced activation under {policy:?} must refuse at the seal gate: {refused:?}"
        );
        assert_eq!(minted.get(), 0, "a refused seal never mints");
    }
}

/// Ordinary seal drains unlinked: the production core seals unlinked over
/// the real ordinary object inventory (no journal root), and the retained
/// fact drains unlinked.
#[test]
fn sealed_ordinary_inventory_drains_unlinked() {
    let scene = SealDrainScene::attest();
    let ordinary = aya_obj::Object::parse(crate::EBPF_OBJECT).expect("ordinary bytes parse");
    let programs: BTreeSet<&str> = ordinary.programs.keys().map(String::as_str).collect();
    let minted = std::cell::Cell::new(0u32);
    let attached = scene
        .seal(&programs, || {
            minted.set(minted.get() + 1);
            Ok(43)
        })
        .expect("a valid subset seals");
    assert!(
        !attached.journal_linked(),
        "the ordinary inventory seals unlinked"
    );
    assert_eq!(
        attached.generation(),
        43,
        "the seal observes the scripted mint"
    );
    assert_eq!(minted.get(), 1, "one successful seal mints once");
    let mut cell = None;
    super::retain_sealed_linkage(&mut cell, &attached);
    assert_eq!(cell, Some(false), "retention keeps the sealed fact");
    assert!(
        !super::drain_linkage_from_sealed(cell),
        "the ordinary seal drains unlinked"
    );
}

/// Partial attach seals unlinked in both directions: either journal root
/// alone seals unlinked through the production core, and the retained
/// fact drains unlinked.
#[test]
fn sealed_partial_journal_pair_drains_unlinked() {
    for (present, generation) in [("p11_entry_journal", 47), ("p11_return_journal", 53)] {
        let scene = SealDrainScene::attest();
        let programs = BTreeSet::from(["p11_entry", "p11_return", present, "task_newtask"]);
        let minted = std::cell::Cell::new(0u32);
        let attached = scene
            .seal(&programs, || {
                minted.set(minted.get() + 1);
                Ok(generation)
            })
            .expect("a valid subset seals");
        assert!(!attached.journal_linked(), "{present} alone seals unlinked");
        assert_eq!(
            attached.generation(),
            generation,
            "the seal observes the scripted mint"
        );
        assert_eq!(minted.get(), 1, "one successful seal mints once");
        let mut cell = None;
        super::retain_sealed_linkage(&mut cell, &attached);
        assert_eq!(cell, Some(false), "retention keeps the sealed fact");
        assert!(
            !super::drain_linkage_from_sealed(cell),
            "{present} alone drains unlinked"
        );
    }
}

/// The real journal object inventory seals linked through the
/// production core: the foundation the flag-on lane builds on. In
/// builds without the journal object the twin pins the omission.
#[test]
fn sealed_real_journal_inventory_drains_linked() {
    if env!("P11SCOPE_JOURNAL_ENABLED") != "1" {
        assert!(super::journal::journal_object().is_empty());
        return;
    }
    let scene = SealDrainScene::attest();
    let journal =
        aya_obj::Object::parse(super::journal::journal_object()).expect("journal bytes parse");
    let programs: BTreeSet<&str> = journal.programs.keys().map(String::as_str).collect();
    let minted = std::cell::Cell::new(0u32);
    let attached = scene
        .seal(&programs, || {
            minted.set(minted.get() + 1);
            Ok(59)
        })
        .expect("a valid subset seals over the journal inventory");
    assert!(
        attached.journal_linked(),
        "the real journal inventory seals linked"
    );
    assert_eq!(
        attached.generation(),
        59,
        "the seal observes the scripted mint"
    );
    assert_eq!(minted.get(), 1, "one successful seal mints once");
    let mut cell = None;
    super::retain_sealed_linkage(&mut cell, &attached);
    assert_eq!(cell, Some(true), "retention keeps the sealed fact");
    assert!(
        super::drain_linkage_from_sealed(cell),
        "the journal seal drains linked"
    );
}

/// The attested factory gates a journal request before any host
/// probe or load: without the journal object the refusal names
/// the finite build reason. With the journal object the gate
/// passes — unprivileged the refusal (if any) is a later host or
/// load stage, never the build reason; privileged the session
/// starts linked with a published generation.
#[test]
fn attested_start_gates_journal_before_any_probe_or_load() {
    let (subset, _dir) = SealDrainScene::attest().into_subset();
    let scope = super::Scope::Pid(std::process::id());
    let spec = super::journal::JournalSpec { key_sizes: false };
    let attempted = super::Session::start_attested(
        subset,
        &scope,
        super::BackendSelection::Singles,
        Some(&spec),
    );
    if env!("P11SCOPE_JOURNAL_ENABLED") != "1" {
        let error = match attempted {
            Ok(_) => panic!("a journal request on a non-journal build refuses"),
            Err(error) => error,
        };
        assert!(
            format!("{error:#}").contains("journal-pair-unavailable-in-build"),
            "the refusal names the build reason: {error:#}"
        );
        return;
    }
    match attempted {
        Ok((session, attached)) => {
            assert!(attached.journal_linked(), "a journal session seals linked");
            let producers = session
                .drain_producers()
                .expect("a journal session retains producers");
            assert!(
                producers.journal_linked(),
                "a journal session drains linked"
            );
            assert!(
                attached.generation() >= 1,
                "a journal session publishes its generation"
            );
        }
        Err(error) => assert!(
            !format!("{error:#}").contains("journal-pair-unavailable-in-build"),
            "past the gate the build reason never fires: {error:#}"
        ),
    }
}

/// The attested factory threads its journal request into the
/// shared factory directly (the public start keeps its shape for
/// its other callers); a copied `None` or a lingering `Self::start`
/// call would silently drop the request.
#[test]
fn attested_start_threads_journal_into_shared_factory() {
    let production = crate::test_support::split_sources::production("src/attach.rs");
    let start = pin_body(production, "pub(crate) fn start_attested(", "\n    }\n").unwrap();
    assert!(
        start.contains("start_with_selected("),
        "start_attested threads through the shared factory: {start}"
    );
    assert!(
        !start.contains("Self::start("),
        "start_attested no longer drops its journal request: {start}"
    );
}

/// A refused instance tracking turns the seal's missing-watch
/// `ProviderInstanceUnproven` into the typed instance cause; every other
/// combination, other unproven sites included, passes through unchanged
/// (exact equality over the whole table).
#[test]
fn seal_refusal_names_the_instance_cause_only_for_unproven_providers() {
    use crate::attach::InstanceHooksCause as Cause;
    use crate::inventory_semantics::{AttachmentSite, SemanticRefusal as R, UnprovenSite};
    let missing = R::ProviderInstanceUnproven(UnprovenSite::SealWatchedMissing);
    let causes = [
        Cause::DisabledByEnv,
        Cause::AggregateOnly,
        Cause::ImageQueryUnavailable,
        Cause::ReleaseUnreadable,
        Cause::LtoKernel,
        Cause::KernelConfigUnreadable,
        Cause::HookLoad,
        Cause::HookActivation,
        Cause::SlotPublication,
    ];
    for cause in causes {
        assert_eq!(
            super::seal_refusal_with_instance_cause(missing, Some(cause)),
            R::InstanceTracking(cause),
        );
    }
    assert_eq!(
        super::seal_refusal_with_instance_cause(missing, None),
        missing,
        "an unproven provider while tracking runs keeps its own refusal"
    );
    for other in [
        R::IncompleteProvider,
        R::Descriptor,
        R::Attachment(AttachmentSite::SealSlot),
        R::Unavailable,
        R::ProviderInstanceUnproven(UnprovenSite::SealPinsChanged),
        R::ProviderInstanceUnproven(UnprovenSite::SealTargetMismatch),
        R::ProviderInstanceUnproven(UnprovenSite::AdmissionValidation),
        R::ProviderInstanceUnproven(UnprovenSite::AdmissionSubject),
        R::ProviderInstanceUnproven(UnprovenSite::AdmissionNoModule),
    ] {
        for instance in [None, Some(Cause::KernelConfigUnreadable)] {
            assert_eq!(
                super::seal_refusal_with_instance_cause(other, instance),
                other,
                "{other:?}/{instance:?} passes through"
            );
        }
    }
}

/// Wiring pin for the mapping above: the attested start routes its seal
/// refusal through `seal_refusal_with_instance_cause` with the session's
/// own typed instance cause (the behavior is pinned by the table test;
/// a live session needs BPF).
#[test]
fn start_attested_maps_seal_refusals_through_the_instance_cause() {
    let production = crate::test_support::split_sources::production("src/attach.rs");
    let start = pin_body(production, "pub(crate) fn start_attested(", "\n    }\n").unwrap();
    assert!(
        start.contains("seal_refusal_with_instance_cause(")
            && start.contains("session.instance.refused_cause()"),
        "the attested start names the instance cause on a refused seal: {start}"
    );
}

/// Ruling item 7: the native seal publishes the attach generation
/// only when the loaded object carries the journal pair (the only
/// journal loader is the flag-on lane). Ordinary seals keep
/// generation 0 with the attach cell untouched, so marker hooks
/// stop at the gated read.
#[test]
fn native_seal_publishes_generation_only_with_journal_pair() {
    let production = crate::test_support::split_sources::production("src/attach.rs");
    let native = production
        .split_once("fn seal_attached_subset_native(")
        .unwrap()
        .1
        .split_once("fn seal_attached_subset_from_programs(")
        .unwrap()
        .0;
    assert!(
        native.contains("journal_pair_present(&programs)"),
        "the mint gates on the loaded pair: {native}"
    );
    assert!(
        native.contains("mint_attach_generation()"),
        "the gated arm still mints: {native}"
    );
    assert!(
        native.contains("Ok(0)"),
        "the ungated arm keeps generation 0: {native}"
    );
}

/// B2(c): journal sessions read their marker control row back as
/// zero and freeze it before any link, matching the Detailed path.
/// The verdict over pure values is pinned in the journal tests;
/// this pins the wiring into the preparation step.
#[test]
fn journal_sessions_read_back_and_freeze_marker_control() {
    let production = crate::test_support::split_sources::production("src/attach.rs");
    let runtime = production
        .split_once("SessionPreparation::ValidateRuntime =>")
        .unwrap()
        .1
        .split_once("SessionPreparation::")
        .unwrap()
        .0;
    assert!(
        runtime.contains("instance::prepare_marker_control(&ebpf, roots)?;"),
        "the Detailed arm keeps its control preparation: {runtime}"
    );
    assert!(
        runtime.contains("journal::prepare_journal_marker_control(&ebpf)?;"),
        "the journal arm reads back and freezes its control row: {runtime}"
    );
}

/// A refused seal retains no linkage and mints nothing: the descriptor
/// refusal and the policy refusal each fail production validation before
/// the mint, keep the sealed cell empty, and drain unlinked. A valid
/// control seals through the same core in the same test.
#[test]
fn refused_seal_retains_no_linkage() {
    let programs = BTreeSet::from(["p11_entry", "p11_return", "task_newtask"]);
    let control = SealDrainScene::attest()
        .seal(&programs, || Ok(59))
        .expect("the valid control seals");
    assert!(!control.journal_linked(), "the control seals unlinked");
    for (name, policy, descriptors) in [
        (
            "descriptors",
            super::CapturePolicy::Allowlisted,
            Err(anyhow::anyhow!("scripted descriptors read failure")),
        ),
        (
            "policy",
            super::CapturePolicy::AggregateOnly,
            Ok(crate::kinds::DESCRIPTORS.to_vec()),
        ),
    ] {
        let minted = std::cell::Cell::new(0u32);
        let refused =
            SealDrainScene::attest().seal_with_inputs(&programs, policy, descriptors, || {
                minted.set(minted.get() + 1);
                Ok(61)
            });
        assert!(refused.is_err(), "the {name} refusal must refuse the seal");
        assert_eq!(minted.get(), 0, "a refused seal mints nothing");
        let cell = None;
        assert!(
            !super::drain_linkage_from_sealed(cell),
            "a refused seal drains unlinked"
        );
    }
}

/// Retention is load-bearing: the same linked seal drains linked once
/// retained, but an unretained (never-sealed) cell drains unlinked.
/// Omitting the retention flips a linked seal to an unlinked drain.
#[test]
fn unretained_linked_seal_drains_unlinked() {
    let programs = BTreeSet::from(["p11_entry_journal", "p11_return_journal"]);
    let attached = SealDrainScene::attest()
        .seal(&programs, || Ok(67))
        .expect("a valid subset seals");
    assert!(
        attached.journal_linked(),
        "the loaded journal pair seals linked"
    );
    assert!(
        !super::drain_linkage_from_sealed(None),
        "an unretained seal drains unlinked"
    );
    let mut cell = None;
    super::retain_sealed_linkage(&mut cell, &attached);
    assert!(
        super::drain_linkage_from_sealed(cell),
        "the retained seal drains linked"
    );
}

/// The drain derivation follows the sealed fact exactly: linked stays
/// linked, unlinked stays unlinked, and a never-sealed session drains
/// unlinked.
#[test]
fn drain_linkage_follows_the_sealed_fact() {
    assert!(
        super::drain_linkage_from_sealed(Some(true)),
        "a linked seal drains linked"
    );
    assert!(
        !super::drain_linkage_from_sealed(Some(false)),
        "an unlinked seal drains unlinked"
    );
    assert!(
        !super::drain_linkage_from_sealed(None),
        "a never-sealed session drains unlinked"
    );
}

/// Linked seal over the real journal object: when the build carries the
/// production journal bytes, the production core seals linked over its
/// parsed program inventory, and the retained fact drains linked.
/// Omitted-object builds assert the omission and skip.
#[test]
fn sealed_real_journal_object_drains_linked() {
    if env!("P11SCOPE_JOURNAL_ENABLED") != "1" {
        assert_eq!(env!("P11SCOPE_JOURNAL_OUTPUTS"), "");
        return;
    }
    let scene = SealDrainScene::attest();
    let journal =
        aya_obj::Object::parse(super::journal::journal_object()).expect("journal bytes parse");
    let programs: BTreeSet<&str> = journal.programs.keys().map(String::as_str).collect();
    let attached = scene
        .seal(&programs, || Ok(71))
        .expect("a valid subset seals");
    assert!(
        attached.journal_linked(),
        "the real journal inventory seals linked"
    );
    let mut cell = None;
    super::retain_sealed_linkage(&mut cell, &attached);
    assert!(
        super::drain_linkage_from_sealed(cell),
        "the real journal seal drains linked"
    );
}

/// The native production sealer delegates to the inventory core: it reads
/// the loaded program inventory and the attach-cell mint from native I/O
/// and seals through the one production core.
#[test]
fn native_seal_delegates_to_the_inventory_core() {
    let production = crate::test_support::split_sources::production("src/attach.rs");
    let start = production
        .find("pub(crate) fn seal_attached_subset_native(")
        .expect("production sealer present");
    let end = production[start..]
        .find("fn seal_attached_subset_from_programs(")
        .expect("production core follows the native sealer");
    let body = &production[start..start + end];
    assert!(
        body.contains("seal_attached_subset_from_programs("),
        "the native sealer must seal through the inventory core"
    );
    assert!(
        body.contains("ebpf.programs()"),
        "the native sealer reads the loaded inventory"
    );
    assert!(
        body.contains("mint_attach_generation()"),
        "the native sealer mints from the attach cell"
    );
    assert!(
        body.contains("&programs,"),
        "the native sealer must seal the live loaded inventory"
    );
}

/// The attested start retains its successful seal through the retention
/// seam, so the producers drain observes the sealed fact. Retention is a
/// single site on the sealed cell, placed after the seal's success: a
/// refused seal (`?`) never reaches it.
#[test]
fn attested_start_retains_through_the_seam() {
    let production = crate::test_support::split_sources::production("src/attach.rs");
    let start = production
        .find("pub(crate) fn start_attested(")
        .expect("attested start present");
    let end = production[start..]
        .find("fn semantic_descriptors(")
        .expect("descriptors read follows the attested start");
    let body = &production[start..start + end];
    assert!(
        body.contains("retain_sealed_linkage("),
        "the attested start must retain through the seam"
    );
    assert_eq!(
        body.matches("retain_sealed_linkage(").count(),
        1,
        "retention is a single site"
    );
    assert!(
        body.contains("sealed_journal_linked"),
        "the attested start retains the sealed cell"
    );
    let sealed = body
        .find("seal_attached_subset_native(")
        .expect("the attested start seals");
    let retained = body
        .find("retain_sealed_linkage(")
        .expect("the attested start retains");
    assert!(sealed < retained, "retention follows the successful seal");
}

/// The production producers drain derives through the linkage seam from
/// the Session's retained sealed fact.
#[test]
fn production_drain_uses_the_linkage_seam() {
    let production = crate::test_support::split_sources::production("src/attach.rs");
    let start = production
        .find("pub(crate) fn drain_producers(")
        .expect("production drain present");
    let end = production[start..]
        .find("pub fn event_drain(")
        .expect("next drain follows the producers drain");
    let body = &production[start..start + end];
    assert!(
        body.contains("drain_linkage_from_sealed("),
        "the production drain must derive through the linkage seam"
    );
    assert!(
        body.contains("journal_linked: drain_linkage_from_sealed(self.sealed_journal_linked)"),
        "the production drain must wire the seam result into the returned linkage"
    );
}

/// Behavioral drain linkage on a real Session (privileged): the
/// substring pins above cannot catch a dead-text copy whose live
/// wiring differs, so this cell seals over the actually loaded
/// program inventory with the native attach-cell mint and reads
/// the linkage back through the real `drain_producers`. A
/// never-sealed session drains unlinked; a session sealed over
/// the loaded journal pair drains linked with the same producer
/// identity; an ordinary session drains unlinked. Builds that
/// omit the journal object refuse the journal start with the
/// finite build reason instead. Runs in the installed linked
/// control cell (journal-on build, real Session).
#[ignore = "privileged: real Session seal-to-drain linkage (installed linked control)"]
#[test]
fn sealed_session_drain_linkage_is_behavioral() -> anyhow::Result<()> {
    use anyhow::Context as _;
    fn start_selected(
        cell: &CollectedSessionCell,
        journal: Option<&super::journal::JournalSpec>,
    ) -> anyhow::Result<super::Session> {
        let init = cell.provider_init_offset()?;
        let (pins, plan) = cell.pin_and_plan(&[init])?;
        super::Session::start_with_selected(
            &plan,
            &super::Scope::Pid(cell.child.id()),
            &pins,
            super::CapturePolicy::Allowlisted,
            None,
            None,
            None,
            super::BackendSelection::Multi,
            None,
            None,
            journal,
            false,
            false,
            super::require_multi_capable_host(),
            || crate::uretprobe_hazard::admit(None, false),
        )
    }

    fn seal_over_loaded_inventory(
        session: &super::Session,
        scene: SealDrainScene,
    ) -> std::result::Result<super::AttachedSemanticSet, SemanticRefusal> {
        let SealDrainScene {
            subset,
            pins,
            domain,
            retained,
            owned,
            _dir: _,
        } = scene;
        let programs: std::collections::BTreeSet<&str> =
            session.ebpf.programs().map(|(name, _)| name).collect();
        let maps = super::instance::InstanceMaps {
            ebpf: &session.ebpf,
        };
        super::seal_attached_subset_from_programs(
            subset,
            domain,
            super::CapturePolicy::Allowlisted,
            Ok(crate::kinds::DESCRIPTORS.to_vec()),
            &retained,
            &owned,
            |id| pins.retain_inventory_target(id).ok(),
            &programs,
            || maps.mint_attach_generation(),
        )
    }

    let cell = CollectedSessionCell::build()?;
    if env!("P11SCOPE_JOURNAL_ENABLED") == "1" {
        let mut session = start_selected(
            &cell,
            Some(&super::journal::JournalSpec { key_sizes: false }),
        )?;
        anyhow::ensure!(
            session.attach_failures().is_empty(),
            "attach failures: {:?}",
            session.attach_failures()
        );
        let unsealed = session
            .drain_producers()
            .context("the started session retains producers")?;
        anyhow::ensure!(
            !unsealed.journal_linked(),
            "a never-sealed session drains unlinked"
        );
        let attached = seal_over_loaded_inventory(&session, SealDrainScene::attest())
            .map_err(|reason| anyhow::anyhow!("journal seal refused: {reason}"))?;
        anyhow::ensure!(
            attached.journal_linked(),
            "the loaded journal pair seals linked"
        );
        // The one retention step `start_attested` performs, through
        // the same production seam, then the real drain readback.
        super::retain_sealed_linkage(&mut session.sealed_journal_linked, &attached);
        let sealed = session
            .drain_producers()
            .context("the sealed session retains producers")?;
        anyhow::ensure!(
            sealed.journal_linked(),
            "the sealed journal pair drains linked through the live wiring"
        );
        anyhow::ensure!(
            sealed.same_producers(&unsealed),
            "linkage is capability, not producer identity"
        );
        anyhow::ensure!(
            session.event_drain()?.consumption_cut().is_ok(),
            "the S1 EVENTS cursor stays live on the linked session"
        );
        session.detach_producers()?;
    } else {
        let refused = start_selected(
            &cell,
            Some(&super::journal::JournalSpec { key_sizes: false }),
        );
        let error = refused.err().context("omitted journal build refuses")?;
        anyhow::ensure!(
            format!("{error:#}").contains("journal-pair-unavailable-in-build"),
            "the omitted build refuses with its finite reason: {error:#}"
        );
    }
    // Ordinary arm in every build: a real ordinary session seals
    // and drains unlinked.
    let mut ordinary = start_selected(&cell, None)?;
    anyhow::ensure!(
        ordinary.attach_failures().is_empty(),
        "attach failures: {:?}",
        ordinary.attach_failures()
    );
    let attached = seal_over_loaded_inventory(&ordinary, SealDrainScene::attest())
        .map_err(|reason| anyhow::anyhow!("ordinary seal refused: {reason}"))?;
    anyhow::ensure!(
        !attached.journal_linked(),
        "the ordinary loaded inventory seals unlinked"
    );
    super::retain_sealed_linkage(&mut ordinary.sealed_journal_linked, &attached);
    let drained = ordinary
        .drain_producers()
        .context("the ordinary session retains producers")?;
    anyhow::ensure!(
        !drained.journal_linked(),
        "the ordinary session drains unlinked through the live wiring"
    );
    ordinary.detach_producers()?;
    Ok(())
}

/// The #[cfg(test)] sealer marks its attachment journal-linked, so
/// the Joint unit suites keep exercising the linked 0.6.0 world.
#[test]
fn test_seal_is_journal_linked() {
    let fixture = crate::semantics_objects::journal::tests::AttestationFixture::new(
        p11scope_ebpf_common::ImageIdentity {
            task_cookie: 71,
            exec_id: 0,
        },
    );
    assert!(
        fixture.attachment().journal_linked(),
        "the test sealer marks its attachment journal-linked"
    );
}

/// `reseal_test_attachment` rebuilds through the test sealer, so a
/// resealed attachment keeps the test seal's linkage.
#[test]
fn reseal_routes_through_the_test_sealer() {
    let production = crate::test_support::split_sources::production("src/attach.rs");
    let start = production
        .find("pub(crate) fn reseal_test_attachment(")
        .expect("test resealer present");
    let body = &production[start..];
    let end = body.find("\n}").expect("test resealer ends");
    assert!(
        body[..end].contains("seal_test_attachment"),
        "the test resealer rebuilds through the test sealer"
    );
}

// ------------------------------------------------------------------
// Length per-group routing (v0.8.0 keymeta Task 2, spec §8.6).
// ------------------------------------------------------------------

mod length_group_fixtures;
use self::length_group_fixtures::{length_group_slot, length_group_slot_aliased};

/// Multi routing twin (§8.6, §12.1): flag on splits the length
/// endpoints out of their base groups into length groups (entry +
/// return always paired, never mixed) while every other group
/// keeps the base pair; flag off links the base pair everywhere
/// and selects no length program at any endpoint.
#[test]
fn journal_length_grouping_splits_length_endpoints_multi() {
    use super::journal::{LENGTH_PROGRAMS, PROGRAMS};
    let slots = vec![
        length_group_slot(0, "C_Sign"),
        length_group_slot(1, "C_Encrypt"),
        length_group_slot(2, "C_SignInit"),
        length_group_slot(3, "C_Verify"),
    ];
    // Slots 0-2 share one provider path; slot 3 is a second path.
    let targets = group_targets(&[
        (0, "/a.so", ElfAbi::Lp64),
        (1, "/a.so", ElfAbi::Lp64),
        (2, "/a.so", ElfAbi::Lp64),
        (3, "/b.so", ElfAbi::Lp64),
    ]);
    // Flag on: length endpoints split into their own groups per path.
    let groups = group_static_slots_with_roots(
        &slots,
        CapturePolicy::Allowlisted,
        false,
        &targets,
        StaticRoots::Detailed,
        None,
        true,
        true,
    )
    .unwrap();
    assert_eq!(
        groups.len(),
        3,
        "length splits /a.so, /b.so keeps one group"
    );
    for group in &groups {
        super::journal::validate_journal_group_pair(group.entry_program, group.return_program)
            .unwrap();
    }
    let length_groups: Vec<_> = groups
        .iter()
        .filter(|group| group.entry_program == LENGTH_PROGRAMS[0])
        .collect();
    assert_eq!(length_groups.len(), 2, "one length group per length path");
    for group in &length_groups {
        assert_eq!(group.return_program, LENGTH_PROGRAMS[1]);
    }
    assert_eq!(group_member_indices(length_groups[0]), vec![0, 1]);
    assert_eq!(group_member_indices(length_groups[1]), vec![3]);
    let base_groups: Vec<_> = groups
        .iter()
        .filter(|group| group.entry_program == PROGRAMS[0])
        .collect();
    assert_eq!(base_groups.len(), 1);
    assert_eq!(base_groups[0].return_program, PROGRAMS[1]);
    assert_eq!(group_member_indices(base_groups[0]), vec![2]);
    // Flag off: every group links the base pair; no endpoint links
    // a length program in either backend selection.
    let groups = group_static_slots_with_roots(
        &slots,
        CapturePolicy::Allowlisted,
        false,
        &targets,
        StaticRoots::Detailed,
        None,
        true,
        false,
    )
    .unwrap();
    assert_eq!(groups.len(), 2, "flag off groups by path only");
    for group in &groups {
        assert_eq!(group.entry_program, PROGRAMS[0]);
        assert_eq!(group.return_program, PROGRAMS[1]);
    }
}

/// Per-backend link deltas (§8.3): on Multi the flag adds +G entry
/// links and +G return links (G = distinct length-endpoint paths);
/// on Singles the length pair substitutes the base pair at
/// already-linked sites (+0/+0, same link count, different
/// programs). Count-only descriptor-zero slots never take the
/// length pair in any mode.
#[test]
fn journal_length_grouping_counts_link_deltas() {
    use super::journal::{LENGTH_PROGRAMS, PROGRAMS};
    let mut slots = vec![
        length_group_slot(0, "C_Sign"),
        length_group_slot(1, "C_SignInit"),
        length_group_slot(2, "C_Decrypt"),
    ];
    slots.push(group_slot(3, 0, SlotSemantics::COUNT_ONLY));
    assert_eq!(slots[3].descriptor_index, 0);
    let targets = group_targets(&[
        (0, "/a.so", ElfAbi::Lp64),
        (1, "/a.so", ElfAbi::Lp64),
        (2, "/b.so", ElfAbi::Lp64),
        (3, "/a.so", ElfAbi::Lp64),
    ]);
    let count_links = |groups: &[StaticGroup]| {
        (groups.len(), groups.len()) // one entry + one return link per group
    };
    let off = group_static_slots_with_roots(
        &slots,
        CapturePolicy::Allowlisted,
        false,
        &targets,
        StaticRoots::Detailed,
        None,
        true,
        false,
    )
    .unwrap();
    let on = group_static_slots_with_roots(
        &slots,
        CapturePolicy::Allowlisted,
        false,
        &targets,
        StaticRoots::Detailed,
        None,
        true,
        true,
    )
    .unwrap();
    // /a.so splits (length + base), /b.so holds only a length slot
    // and keeps one group: +1/+1 here. Each length path with base
    // siblings adds exactly one group (Multi +G/+G bounds it).
    assert_eq!(count_links(&off), (2, 2));
    assert_eq!(count_links(&on), (3, 3));
    for group in on
        .iter()
        .filter(|group| group_member_indices(group).contains(&3u32))
    {
        assert_eq!(group.entry_program, PROGRAMS[0], "count-only stays base");
        assert_eq!(group.return_program, PROGRAMS[1]);
    }
    // Singles substitution: the same slots take the same link
    // count in both modes, with per-slot program substitution.
    let off_plan = singles_journal_link_plan(&slots, false);
    let on_plan = singles_journal_link_plan(&slots, true);
    assert_eq!(off_plan.len(), slots.len());
    assert_eq!(on_plan.len(), slots.len(), "Singles +0/+0 links");
    for (index, entry, ret) in &off_plan {
        assert_eq!(*entry, PROGRAMS[0], "slot {index}: flag off entry");
        assert_eq!(*ret, PROGRAMS[1], "slot {index}: flag off return");
    }
    for (index, entry, ret) in &on_plan {
        let (want_entry, want_return) = if [0u32, 2u32].contains(index) {
            (LENGTH_PROGRAMS[0], LENGTH_PROGRAMS[1])
        } else {
            (PROGRAMS[0], PROGRAMS[1])
        };
        assert_eq!(*entry, want_entry, "slot {index}: flag on entry");
        assert_eq!(*ret, want_return, "slot {index}: flag on return");
    }
}

/// Multi routing twin (§8.6): a `C_Verify`/`C_VerifyFinal` slot
/// (canonical `C_Verify` descriptor, conflicting scalar args 4
/// vs 2) stays in a base group with the flag on, while a
/// single-name `C_VerifyFinal` slot splits into its own length
/// group. Length stays unavailable on the conflict, exact on
/// the single name.
#[test]
fn journal_length_grouping_keeps_conflicting_alias_on_base_multi() {
    use super::journal::{LENGTH_PROGRAMS, PROGRAMS};
    let slots = vec![
        length_group_slot_aliased(0, "C_Verify", &["C_Verify", "C_VerifyFinal"]),
        length_group_slot_aliased(1, "C_VerifyFinal", &["C_VerifyFinal"]),
    ];
    assert_eq!(
        slots[0].descriptor_index,
        crate::kinds::function_id("C_Verify").unwrap() + 1
    );
    let targets = group_targets(&[(0, "/a.so", ElfAbi::Lp64), (1, "/a.so", ElfAbi::Lp64)]);
    let groups = group_static_slots_with_roots(
        &slots,
        CapturePolicy::Allowlisted,
        false,
        &targets,
        StaticRoots::Detailed,
        None,
        true,
        true,
    )
    .unwrap();
    assert_eq!(groups.len(), 2, "conflict splits base from length");
    for group in &groups {
        super::journal::validate_journal_group_pair(group.entry_program, group.return_program)
            .unwrap();
        let members = group_member_indices(group);
        if members.contains(&0) {
            assert_eq!(members, vec![0]);
            assert_eq!(group.entry_program, PROGRAMS[0], "conflict stays base");
            assert_eq!(group.return_program, PROGRAMS[1]);
        } else {
            assert_eq!(members, vec![1]);
            assert_eq!(
                group.entry_program, LENGTH_PROGRAMS[0],
                "single takes length"
            );
            assert_eq!(group.return_program, LENGTH_PROGRAMS[1]);
        }
    }
}

/// Singles routing twin (§8.6): the same conflicting alias keeps
/// the base pair in the per-slot link plan with the flag on,
/// while the single-name slot substitutes the length pair.
/// A dynamic attach re-proves exactly the object it links, never the whole
/// pin set: the loader and export attach gates run per member, so an
/// all-objects re-verification would re-fstat every pinned file on every
/// arm. The attached object's own pin is still proved fresh on every
/// attach (fail closed); other objects are proved by their own attaches.
#[test]
fn dynamic_attaches_reverify_only_the_attached_object() {
    fn body<'a>(source: &'a str, signature: &str) -> &'a str {
        source
            .split_once(signature)
            .unwrap()
            .1
            .split_once("\n    }")
            .unwrap()
            .0
    }
    fn contract(text: &str) -> bool {
        text.contains("check_object_unchanged(object)")
            && !text.contains("objects.check_unchanged()")
    }
    let source = crate::test_support::split_sources::read("src/attach.rs");
    for signature in [
        "    pub(crate) fn attach_dynamic_loader(",
        "    pub(crate) fn attach_dynamic_export(",
    ] {
        let text = body(source, signature);
        assert!(contract(text), "unscoped pin re-proof in {signature}");
        let start = source.find(signature).unwrap();
        let widened =
            source[start..].replacen("check_object_unchanged(object)", "check_unchanged()", 1);
        assert!(
            !contract(&format!("{}{}", &source[..start], widened)),
            "widened the re-proof in {signature}"
        );
        let dropped = source[start..].replacen("check_object_unchanged(object)", "Ok(true)", 1);
        assert!(
            !contract(&format!("{}{}", &source[..start], dropped)),
            "dropped the re-proof in {signature}"
        );
    }
}

#[test]
fn journal_length_link_plan_keeps_conflicting_alias_on_base_singles() {
    use super::journal::{LENGTH_PROGRAMS, PROGRAMS};
    let slots = vec![
        length_group_slot_aliased(0, "C_Verify", &["C_Verify", "C_VerifyFinal"]),
        length_group_slot_aliased(1, "C_VerifyFinal", &["C_VerifyFinal"]),
    ];
    let plan = singles_journal_link_plan(&slots, true);
    assert_eq!(
        plan,
        vec![
            (0, PROGRAMS[0], PROGRAMS[1]),
            (1, LENGTH_PROGRAMS[0], LENGTH_PROGRAMS[1]),
        ]
    );
    let plan = singles_journal_link_plan(&slots, false);
    assert_eq!(
        plan,
        vec![(0, PROGRAMS[0], PROGRAMS[1]), (1, PROGRAMS[0], PROGRAMS[1]),]
    );
}
