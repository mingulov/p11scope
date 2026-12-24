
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
        "count_only::switches::",
        "has_slot_link",
        "AttachKey::of",
        "descriptor_index != 0",
        "descriptor_index == 0",
        "\"p11_entry\"",
        "unsafe_present",
        "SLOT_COUNT_ONLY_SET",
        "read back",
        "self.book.retained()",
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
        match (text.find("already set"), text.find(".set_count_only(")) {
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
    for marker in ["already set", ".set_count_only("] {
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
            && downgrade.contains("count_only.dispute(")
            && switched.contains("count_only.disputed_slots()")
    }
    let source = crate::test_support::split_sources::read("src/attach.rs");
    assert!(
        contract(source),
        "a refused downgrade commit must dispute attested revalidation"
    );
    // The owner of the disputed set records the slot and reports it back.
    for (item, effect) in [
        ("CountOnly::dispute", "count_only_disputed.insert(slot)"),
        (
            "CountOnly::disputed_slots",
            "count_only_disputed.iter().copied()",
        ),
    ] {
        assert!(
            crate::test_support::split_sources::item_body("src/attach.rs", item).contains(effect),
            "{item} must keep {effect}"
        );
    }
    for (signature, marker) in [
        ("    pub fn downgrade_in_place(", "disputes_attestation"),
        ("    pub fn downgrade_in_place(", "count_only.dispute("),
        (
            "    pub(super) fn count_only_switched(",
            "count_only.disputed_slots()",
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
        text.contains("count_only::switches::gate(")
            && text.contains("count-only switch is set")
    }
    let source = crate::test_support::split_sources::read("src/attach.rs");
    assert!(
        contract(source),
        "attach_targets must refuse a set switch for a semantic slot"
    );
    // The skip arm lives with the map's owner.
    let owner = crate::test_support::split_sources::read("src/bpf_maps/count_only.rs");
    assert!(
        owner.contains(".and_then(|map| Array::try_from(map).ok())"),
        "an absent or misshapen switch map must stay open"
    );
    let start = source.find("    pub(crate) fn attach_targets(").unwrap();
    for marker in [
        "count_only::switches::",
        "count-only switch is set",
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
    let bpf_text = crate::test_support::split_sources::read("crates/ebpf/src/main.rs");
    assert!(
        contract(attach, bpf_text),
        "the template continuation resolves the stored bit with no re-read"
    );
    let start = attach.find("    pub fn downgrade_in_place(").unwrap();
    let tail = attach[start..].replacen("unsafe-decoder build takes today's path", "REMOVED", 1);
    assert!(
        !contract(&format!("{}{}", &attach[..start], tail), bpf_text),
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
