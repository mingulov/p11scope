//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Actual private journal roots and their emitted native call graph.

#[path = "native_journal_roots/native.rs"]
mod native;
#[path = "native_journal_roots/records.rs"]
mod records;
#[path = "../crates/ebpf/src/journal_roots.rs"]
mod root_writers;

/// In-place downgrade (A′): only a switched slot's BEGIN decision
/// consults the narrowed arm — `begin()` takes the slot's switch bit
/// and decides through the shared pure `begin_action`, so a planned
/// descriptor-0 call (switch unset) keeps today's Gap path while a
/// downgraded call never re-enters the capture-failure arm. The
/// frozen `begin_decision` contract in `records` stays untouched.
#[test]
fn switched_calls_decide_begin_through_the_narrowed_arm() {
    const SOURCE: &str = include_str!("../crates/ebpf/src/journal_roots.rs");
    fn begin_body(source: &str) -> Option<&str> {
        source
            .split_once("    pub(crate) fn begin(")
            .map(|(_, tail)| tail)
            .and_then(|tail| tail.split_once("\n    }\n").map(|(text, _)| text))
    }
    fn contract(source: &str) -> bool {
        let Some(text) = begin_body(source) else {
            return false;
        };
        text.contains("switched: bool")
            && text.contains("begin_action(switched,")
            && text.contains("BeginAction::Skip")
            && text.contains("BeginAction::Gap")
            && !text.contains("if descriptor == 0 {")
    }
    assert!(
        contract(SOURCE),
        "journal begin() must gate its narrowed arm on the switch bit"
    );
    let start = SOURCE.find("    pub(crate) fn begin(").unwrap();
    for marker in [
        "switched: bool",
        "begin_action(switched,",
        "BeginAction::Skip",
        "BeginAction::Gap",
    ] {
        let tail = SOURCE[start..].replacen(marker, "REMOVED", 1);
        assert!(
            !contract(&format!("{}{}", &SOURCE[..start], tail)),
            "removed {marker}"
        );
    }
}

/// Length stash (v0.8.0 keymeta Task 2): every entry acquisition
/// flows through the single shared `acquire_length_entry_args!`
/// invocation — the raw reader with the probe context, the layout
/// and the descriptor-derived mask variable, spelled exactly once
/// — whose exact fetch sequence the ebpf-common twin asserts with
/// a spy at the production boundary. The comment-free stash
/// signature and prologue are pinned contiguously (whitespace
/// normalized) through that call, so the mask resolves from the
/// stash's own descriptor parameter and a zero mask (count-only,
/// narrowed, unlisted, corrupt, info) runs the complete zero-mask
/// block before any acquisition: a relay outer opens exactly its
/// pending row (no fetch, no read), every other descriptor runs
/// the refusal — stale-row delete and return. No `arg_u64` use of
/// any spelling may remain in the stash body outside the pinned
/// invocation: an extra read there — or a widened mask in the
/// invocation — would bypass the shared guard-to-index binding
/// the twin pins.
#[test]
fn length_stash_acquires_only_through_the_shared_masked_call() {
    const SOURCE: &str = include_str!("../crates/ebpf/src/journal_roots.rs");
    fn stash_body(source: &str) -> Option<&str> {
        source
            .split_once("    fn stash_length_entry(")
            .map(|(_, tail)| tail)
            .and_then(|tail| tail.split_once("\n    }\n").map(|(text, _)| text))
    }
    /// Code tokens of the stash body: line comments document the
    /// reader and the mask in prose, so only non-comment text is
    /// pinned. The body holds no string literal or `/` operator, so
    /// `//` always opens a comment; a future `//` inside a literal
    /// would truncate that line and fail the pin closed.
    fn code_tokens(text: &str) -> String {
        text.lines()
            .map(|line| line.split("//").next().unwrap_or(""))
            .collect::<Vec<_>>()
            .join("\n")
    }
    /// Whitespace-normalized form: every whitespace run becomes one
    /// space, so the prologue pin ignores indentation and line breaks
    /// but still fails on any inserted, removed or reworded token.
    fn normalize(text: &str) -> String {
        text.split_whitespace().collect::<Vec<_>>().join(" ")
    }
    fn contract(source: &str) -> bool {
        let Some(text) = stash_body(source) else {
            return false;
        };
        // Every check below runs on the normalized stash, so a line
        // break inside a whitespace run never fails the pin while
        // any inserted, removed or reworded token still does.
        let code = normalize(&code_tokens(text));
        // The sole acquisition: the shared macro exactly once, with
        // the raw reader, the probe context, the layout and the
        // descriptor-derived mask variable. A widened mask
        // expression (`mask | 64`) would hand descriptor 31 [3, 4, 6]
        // instead of the authorized [3, 4].
        const INVOCATION: &str =
            "acquire_length_entry_args!(arg_u64, ctx, layout, mask, words, present);";
        if code.matches("acquire_length_entry_args!").count() != 1 || !code.contains(INVOCATION) {
            return false;
        }
        // Contiguous signature-to-acquisition pin (comment-free above,
        // whitespace normalized): the stash parameter list, the
        // descriptor-derived mask, the complete zero-mask block
        // (relay-pending insert, then the ordinary stale-row delete
        // and return) and the acquisition preamble appear
        // contiguously through the sole macro call. A rebound
        // `descriptor` before the mask definition, or any weakening
        // of the `if mask == 0` condition, the relay gate, the
        // pending insert or the refusal body, breaks the contiguity
        // and fails closed.
        const PROLOGUE: &str = "ctx: &ProbeContext, key: &StartKey, descriptor: u32, layout: LinuxLayout, ) { let mask = length_entry_fetch_mask(descriptor); if mask == 0 { let mut row = EvidenceStart::default(); if length_relay_kind_for_descriptor(descriptor).is_some() { let start_ts_ns = unsafe { p11_owner_start_get(key, 0).as_ref() }.map(|start| start.ts_ns); if relay_pending_row(&mut row, descriptor, layout, start_ts_ns.unwrap_or(0)) { if EVIDENCE_START.insert(key, &row, 0).is_err() { bump_evidence(EVIDENCE_LENGTH_INSERT_FAILURES); } return; } } let _ = EVIDENCE_START.remove(key); return; } let start_ts_ns = unsafe { p11_owner_start_get(key, 0).as_ref() }.map(|start| start.ts_ns); let mut row = EvidenceStart::default(); let mut words = [0u64; 7]; let mut present: u8 = 0; acquire_length_entry_args!(arg_u64, ctx, layout, mask, words, present);";
        if !code.starts_with(&normalize(PROLOGUE)) {
            return false;
        }
        // Descriptor-derived mask: the single definition resolves from
        // the stash parameter the prologue pins.
        const DEFINITION: &str = "let mask = length_entry_fetch_mask(descriptor);";
        if code.matches(DEFINITION).count() != 1 {
            return false;
        }
        // No other mask use: past the definition, `mask` names only
        // the refusal check and the pinned invocation argument.
        if code.replacen(DEFINITION, "", 1).matches("mask").count() != 2 {
            return false;
        }
        // No raw reader outside the pinned invocation: no `arg_u64`
        // use of any spelling survives beside the shared call.
        !code.replacen(INVOCATION, "", 1).contains("arg_u64")
    }
    assert!(
        contract(SOURCE),
        "stash_length_entry must run the zero-mask block (relay-pending insert, then stale-row delete and return) before acquiring, then acquire only through the single exact acquire_length_entry_args!(arg_u64, ctx, layout, mask, words, present) invocation with no other arg_u64 use"
    );
    let start = SOURCE.find("    fn stash_length_entry(").unwrap();
    // A wrapped spelling of the pinned invocation (a line break
    // inside a whitespace run) still satisfies the contract.
    let wrapped = SOURCE[start..].replacen(
        "acquire_length_entry_args!(arg_u64, ctx, layout, mask, words, present);",
        "acquire_length_entry_args!(arg_u64,\n            ctx, layout, mask, words, present);",
        1,
    );
    assert!(
        contract(&format!("{}{}", &SOURCE[..start], wrapped)),
        "a wrapped pinned invocation must satisfy the contract"
    );
    let tail = SOURCE[start..].replacen("acquire_length_entry_args!", "REMOVED!", 1);
    assert!(
        !contract(&format!("{}{}", &SOURCE[..start], tail)),
        "a stash that bypasses the shared call must fail the contract"
    );
    let tail = SOURCE[start..].replacen(
        "        let mut fetch = ",
        "        let _ = arg_u64(ctx, 6, layout);\n        let mut fetch = ",
        1,
    );
    assert!(
        !contract(&format!("{}{}", &SOURCE[..start], tail)),
        "an extra direct fetch beside the shared call must fail the contract"
    );
    let tail = SOURCE[start..].replacen("length_entry_fetch_mask(descriptor)", "REMOVED", 1);
    assert!(
        !contract(&format!("{}{}", &SOURCE[..start], tail)),
        "an unmasked stash must fail the contract"
    );
    // A widened mask in the invocation (descriptor 31/C_Encrypt:
    // authorized [3, 4] becomes [3, 4, 6]) must fail the contract.
    let tail = SOURCE[start..].replacen(
        "acquire_length_entry_args!(arg_u64, ctx, layout, mask, words, present);",
        "acquire_length_entry_args!(arg_u64, ctx, layout, mask | 64, words, present);",
        1,
    );
    assert!(
        !contract(&format!("{}{}", &SOURCE[..start], tail)),
        "a widened mask in the shared call must fail the contract"
    );
    // An equivalent parenthesized spelling of a direct fetch beside
    // the shared call must fail the contract.
    let tail = SOURCE[start..].replacen(
        "        let mut fetch = ",
        "        let _ = (arg_u64)(ctx, 6, layout);\n        let mut fetch = ",
        1,
    );
    assert!(
        !contract(&format!("{}{}", &SOURCE[..start], tail)),
        "an equivalent parenthesized direct fetch must fail the contract"
    );
    // A rebound descriptor before the mask definition (descriptor 94
    // selects the DecapsulateKey scalar [6] even on an Encrypt
    // descriptor 31 authorizing [3, 4], or a narrowed 0 authorizing
    // none) must fail the contract.
    let tail = SOURCE[start..].replacen(
        "        let mask = length_entry_fetch_mask(descriptor);",
        "        let descriptor = 94;\n        let mask = length_entry_fetch_mask(descriptor);",
        1,
    );
    assert!(
        !contract(&format!("{}{}", &SOURCE[..start], tail)),
        "a rebound descriptor before the mask definition must fail the contract"
    );
    // A weakened zero-mask refusal (descriptor 0 bypasses the required
    // early delete and return) must fail the contract.
    let tail = SOURCE[start..].replacen(
        "        if mask == 0 {",
        "        if mask == 0 && descriptor != 0 {",
        1,
    );
    assert!(
        !contract(&format!("{}{}", &SOURCE[..start], tail)),
        "a weakened zero-mask refusal must fail the contract"
    );
    // A relay gate admitting every zero-mask descriptor (any
    // kindless call opens a pending row) must fail the contract.
    let tail = SOURCE[start..].replacen(
        "if length_relay_kind_for_descriptor(descriptor).is_some() {",
        "if true {",
        1,
    );
    assert!(
        !contract(&format!("{}{}", &SOURCE[..start], tail)),
        "an ungated relay-pending insert must fail the contract"
    );
    // A fetch inside the zero-mask relay arm (the pending row must
    // open with no read) must fail the contract.
    let tail = SOURCE[start..].replacen(
        "            let mut row = EvidenceStart::default();",
        "            let mut row = EvidenceStart::default();\n            let _ = arg_u64(ctx, 4, layout);",
        1,
    );
    assert!(
        !contract(&format!("{}{}", &SOURCE[..start], tail)),
        "a fetch inside the zero-mask relay arm must fail the contract"
    );
    // A relay arm without its pending insert (the outer never gets
    // a row to fill) must fail the contract.
    let tail = SOURCE[start..].replacen(
        "                if EVIDENCE_START.insert(key, &row, 0).is_err() {",
        "                if REMOVED {",
        1,
    );
    assert!(
        !contract(&format!("{}{}", &SOURCE[..start], tail)),
        "a relay arm without its pending insert must fail the contract"
    );
}

/// Shared length acquisition (v0.8.0 keymeta Task 2): the
/// production fetch macro binds each guard to its own literal
/// index — six `$fetch($ctx, N, $layout)` calls, each exactly
/// once, each under `$mask & (1 << N)`, nothing else. A dynamic
/// index becomes register-offset pt_regs arithmetic (`ctx += reg`),
/// which the kernel verifier rejects with "dereference of modified
/// ctx ptr" on every kernel (observed on 6.6/6.12/7.0); index 0 is
/// never an approved length position. The ebpf-common behavioral
/// twin asserts the same binding by executing the shared macro;
/// this pin locks the structure.
#[test]
fn length_acquisition_binds_each_guard_to_its_literal_index() {
    const SOURCE: &str = include_str!("../crates/ebpf-common/src/object_flow.rs");
    fn acquire_body(source: &str) -> Option<&str> {
        source
            .split_once("macro_rules! acquire_length_entry_args")
            .map(|(_, tail)| tail)
            .and_then(|tail| tail.split_once("\n}\n").map(|(text, _)| text))
    }
    fn guard_before(text: &str, position: usize) -> Option<u8> {
        let guard = text[..position].rfind("mask & 0x")?;
        let digits = text.get(guard + "mask & 0x".len()..guard + "mask & 0x".len() + 2)?;
        u8::from_str_radix(digits, 16).ok()
    }
    fn contract(source: &str) -> bool {
        let Some(text) = acquire_body(source) else {
            return false;
        };
        // Exactly six fetch calls exist, each literal exactly once,
        // and each sits under its own mask bit.
        text.matches("$fetch($ctx, ").count() == 6
            && (1..=6u8).all(|index| {
                let marker = format!("$fetch($ctx, {index}, $layout)");
                if text.matches(&marker).count() != 1 {
                    return false;
                }
                let position = text.find(&marker).expect("counted once");
                guard_before(text, position) == Some(1u8 << index)
            })
    }
    assert!(
        contract(SOURCE),
        "acquire_length_entry_args must fetch each literal index 1..=6 exactly once, each under its own mask bit"
    );
    let start = SOURCE
        .find("macro_rules! acquire_length_entry_args")
        .unwrap();
    // Swapped guard bits 1/2: the descriptor-35 shape (C_Decrypt,
    // authorized [2]) would acquire index 1 instead.
    let tail = SOURCE[start..]
        .replacen("if $mask & 0x02 != 0", "if $mask & 0xZZ != 0", 1)
        .replacen("if $mask & 0x04 != 0", "if $mask & 0x02 != 0", 1)
        .replacen("if $mask & 0xZZ != 0", "if $mask & 0x04 != 0", 1);
    assert!(
        !contract(&format!("{}{}", &SOURCE[..start], tail)),
        "swapped guard bits must fail the contract"
    );
    // An extra seventh-argument fetch: the descriptor-31 shape
    // (C_Encrypt, authorized [3, 4]) would acquire [3, 4, 6].
    let tail = SOURCE[start..].replacen(
        "$present |= 0x40;\n            }\n        }",
        "$present |= 0x40;\n            }\n        }\n        let _ = $fetch($ctx, 6, $layout);",
        1,
    );
    assert!(
        !contract(&format!("{}{}", &SOURCE[..start], tail)),
        "an extra fetch must fail the contract"
    );
    let tail = SOURCE[start..].replacen("$fetch($ctx, 3, $layout)", "REMOVED", 1);
    assert!(
        !contract(&format!("{}{}", &SOURCE[..start], tail)),
        "a removed fetch must fail the contract"
    );
    let tail = SOURCE[start..].replacen(
        "$fetch($ctx, 3, $layout)",
        "$fetch($ctx, index, $layout)",
        1,
    );
    assert!(
        !contract(&format!("{}{}", &SOURCE[..start], tail)),
        "a dynamic fetch index must fail the contract"
    );
    let tail = SOURCE[start..].replacen("$fetch($ctx, 3, $layout)", "$fetch($ctx, 0, $layout)", 1);
    assert!(
        !contract(&format!("{}{}", &SOURCE[..start], tail)),
        "an index-0 fetch must fail the contract"
    );
}

/// Length trailer (v0.8.0 keymeta Task 2): the START stamp lookup
/// null-checks its pointer through an explicit `is_null` branch
/// before any field load. Folding the lookup into an
/// `as_ref().map(ts)` Option chain lets LLVM merge the null check
/// with the adapter's downstream flag arithmetic into a bitwise OR
/// on the map pointer itself, which the verifier rejects ("bitwise
/// operator |= on pointer prohibited", observed on 7.0).
#[test]
fn length_trailer_null_checks_the_start_pointer_explicitly() {
    const SOURCE: &str = include_str!("../crates/ebpf/src/journal_roots.rs");
    fn trailer_body(source: &str) -> Option<&str> {
        source
            .split_once("    pub(crate) fn length_trailer_for_return(")
            .map(|(_, tail)| tail)
            .and_then(|tail| tail.split_once("\n    }\n").map(|(text, _)| text))
    }
    fn contract(source: &str) -> bool {
        let Some(text) = trailer_body(source) else {
            return false;
        };
        text.contains("start.is_null()") && !text.contains(".map(|start| start.ts_ns)")
    }
    assert!(
        contract(SOURCE),
        "length_trailer_for_return must null-check the START pointer explicitly"
    );
    let start = SOURCE
        .find("    pub(crate) fn length_trailer_for_return(")
        .unwrap();
    let tail = SOURCE[start..].replacen("start.is_null()", "REMOVED", 1);
    assert!(
        !contract(&format!("{}{}", &SOURCE[..start], tail)),
        "removed start.is_null()"
    );
    let tail = SOURCE[start..].replacen(
        "Some(unsafe { (*start).ts_ns })",
        "unsafe { p11_owner_start_get(key, 0).as_ref() }.map(|start| start.ts_ns)",
        1,
    );
    assert!(
        !contract(&format!("{}{}", &SOURCE[..start], tail)),
        "an as_ref().map chain must fail the contract"
    );
}

/// Length END (v0.8.0 keymeta Task 2): the 648 path stamps the
/// cookie-derived function ordinal into the payload's target
/// function. Sync START rows leave it `FUNCTION_NONE`, and the
/// trailer validator matches the kind against the
/// function-addressed evidence row — a 648 carrying -1 fails
/// closed, shedding every length call (observed: 172 arrivals, 0
/// decodes, all joins lost). The root's length dispatch
/// guarantees a valid length descriptor here. The whole
/// `ordinary_return` body is pinned exactly, from the signature's
/// opening brace to its brace-depth-matched close: the derivation,
/// the `- 1` offset and the store are all load-bearing, so an
/// arithmetic edit that keeps every marker substring intact still
/// fails.
#[test]
fn length_end_stamps_the_cookie_derived_function() {
    const SOURCE: &str = include_str!("../crates/ebpf/src/journal_roots.rs");
    const SIGNATURE: &str = "    pub(crate) fn ordinary_return<Record: ReturnPayload>(";
    // Whitespace runs collapse to one space, so indentation and line
    // breaks are free inside a pinned body while any inserted, removed
    // or reworded token still fails the exact comparison.
    fn normalized(text: &str) -> String {
        text.split_whitespace().collect::<Vec<_>>().join(" ")
    }
    /// Code tokens only: line comments document the body in prose, so
    /// they are dropped before the exact pin. The body holds no string
    /// literal or `/` operator, so `//` always opens a comment; a future
    /// one inside a literal would truncate that line and fail the pin
    /// closed.
    fn code_only(text: &str) -> String {
        text.lines()
            .map(|line| line.split("//").next().unwrap_or(""))
            .collect::<Vec<_>>()
            .join("\n")
    }
    fn matching_brace(text: &str, open: usize) -> Option<usize> {
        let mut depth = 0usize;
        for (index, ch) in text[open..].char_indices() {
            match ch {
                '{' => depth += 1,
                '}' => {
                    depth = depth.checked_sub(1)?;
                    if depth == 0 {
                        return Some(open + index);
                    }
                }
                _ => {}
            }
        }
        None
    }
    /// Whole function body: from the opening brace after the signature
    /// prefix `marker` to its brace-depth-matched close (not the first
    /// `}`: a nested block must not terminate the slice early).
    fn function_body<'a>(source: &'a str, marker: &str) -> Option<&'a str> {
        let at = source.find(marker)?;
        let open = source[at + marker.len()..]
            .find('{')
            .map(|rel| at + marker.len() + rel)?;
        let close = matching_brace(source, open)?;
        Some(&source[open + 1..close])
    }
    fn ordinary_return_contract(source: &str) -> bool {
        // The expected body is written one source line per line for
        // readability; both sides go through the same whitespace
        // normalization, so the comparison is exact in tokens.
        const EXPECTED: &str = r#"let key = *key;
let accounting = account_return(&ctx, key.slot, unsafe { (*start).ts_ns }, layout);
if flags & FLAG_POLICY_AGGREGATE != 0 {
if remove(&key, true, 0) != 0 {
unsafe { p11_object_fault() };
bump_evidence(EVIDENCE_UNMATCHED_RETURNS);
}
if Record::LENGTH {
length_return_abandon(&key);
}
return 0;
}
let mut image = ImageIdentity::default();
if unsafe { p11_link_current_identity(&mut image) } != 1
|| !image_pair_matches(unsafe { (*start).image }, image)
{
if remove(&key, true, JOURNAL_REASON_IDENTITY_REFUSED) != 0 {
unsafe { p11_object_fault() };
bump_evidence(EVIDENCE_UNMATCHED_RETURNS);
}
gap();
bump_evidence(EVIDENCE_SEMANTIC_CAPTURE_FAILURES);
if Record::LENGTH {
length_return_abandon(&key);
}
return 0;
}
let facts =
unsafe { capture_return_facts::<true>(&ctx, &*start, flags, layout, accounting) };
let Some(mut entry) = EVENTS.reserve::<Record>(0) else {
if remove(&key, true, JOURNAL_REASON_SYNC_RETURN_RESULT_LOST) != 0 {
unsafe { p11_object_fault() };
bump_evidence(EVIDENCE_UNMATCHED_RETURNS);
}
gap();
bump_evidence(EVIDENCE_RING_LOSS);
if Record::LENGTH {
length_return_abandon(&key);
}
return 0;
};
let record = entry.as_mut_ptr();
let raw = unsafe { core::ptr::addr_of_mut!((*Record::payload(record)).base) };
unsafe {
fill_call_event(
core::ptr::addr_of_mut!((*raw).event),
&*start,
key.slot,
&facts,
);
route(core::ptr::addr_of_mut!((*raw).event));
let _ = p11_instance_return(&key, core::ptr::addr_of_mut!((*raw).continuity));
}
if Record::LENGTH {
let descriptor = cookie_descriptor(cookie_of(&ctx));
unsafe {
core::ptr::addr_of_mut!((*raw).event.target_function).write(descriptor - 1);
}
}
let joined = unsafe { continuity_joins(&(*raw).continuity) };
if !joined {
let bump = join_refusal_bump(unsafe { &(*raw).continuity }, unsafe {
p11_instance_coverage_cell()
});
let outcome = preserve_refused_base(
|| remove(&key, true, JOURNAL_REASON_IDENTITY_REFUSED) == 0,
|| unsafe { p11_object_fault() },
|| {
let ok = EVENTS.output::<EventRecord>(unsafe { &*raw }, 0).is_ok();
if ok {
bump_produced(PRODUCED_EVENTS);
}
ok
},
);
entry.discard(0);
if outcome == RefusedBaseOutcome::OutputFailed {
bump_evidence(EVIDENCE_RING_LOSS);
}
gap();
let (unmatched, semantic) = refused_join_accounting(outcome, bump);
if unmatched {
bump_evidence(EVIDENCE_UNMATCHED_RETURNS);
}
if semantic {
bump_evidence(EVIDENCE_SEMANTIC_CAPTURE_FAILURES);
}
if Record::LENGTH {
length_return_abandon(&key);
}
return 0;
}
let trailer = if Record::LENGTH {
length_trailer_for_return(&key, &ctx, accounting.rv, layout, joined)
} else {
LengthTrailer {
version: 0,
kind: 0,
status: 0,
reserved: [0; 4],
value: 0,
}
};
let completed = if Record::LENGTH {
unsafe { complete_length(record.cast(), &key, true, &trailer) }
} else {
unsafe { complete(record.cast(), &key, true) }
};
let Some(reason) = completed else {
if remove(&key, true, JOURNAL_REASON_SYNC_RETURN_RESULT_LOST) != 0 {
unsafe { p11_object_fault() };
bump_evidence(EVIDENCE_UNMATCHED_RETURNS);
}
entry.discard(0);
gap();
bump_evidence(EVIDENCE_SEMANTIC_CAPTURE_FAILURES);
return 0;
};
if remove(&key, true, reason) != 0 {
unsafe { p11_object_fault() };
entry.discard(0);
bump_evidence(EVIDENCE_UNMATCHED_RETURNS);
return 0;
}
entry.submit(0);
bump_produced(PRODUCED_EVENTS);
0"#;
        let Some(text) = function_body(source, SIGNATURE) else {
            return false;
        };
        normalized(&code_only(text)) == normalized(EXPECTED)
    }
    assert!(
        ordinary_return_contract(SOURCE),
        "ordinary_return must stamp the cookie-derived function on the 648 path; its whole body must match the exact pin"
    );
    let text = function_body(SOURCE, SIGNATURE).unwrap();
    let text_start = text.as_ptr() as usize - SOURCE.as_ptr() as usize;
    for marker in [
        "let descriptor = cookie_descriptor(cookie_of(&ctx));",
        "core::ptr::addr_of_mut!((*raw).event.target_function).write(descriptor - 1)",
    ] {
        let mut search_from = 0;
        let mut occurrences = 0;
        while let Some(rel) = text[search_from..].find(marker) {
            let at = text_start + search_from + rel;
            let mut mutant = SOURCE.to_string();
            mutant.replace_range(at..at + marker.len(), "REMOVED");
            assert!(
                !ordinary_return_contract(&mutant),
                "removing {marker} occurrence {occurrences} must fail the ordinary-return contract"
            );
            occurrences += 1;
            search_from += rel + marker.len();
        }
        assert!(occurrences > 0, "marker {marker} must occur");
    }
    // Arithmetic mutants that keep every marker substring intact: the
    // descriptor shifted by one (Devin's shape) and decoded from the
    // wrong cookie word.
    let derivation = "let descriptor = cookie_descriptor(cookie_of(&ctx));";
    let at = text.find(derivation).unwrap() + text_start;
    for mutant_line in [
        "let descriptor = cookie_descriptor(cookie_of(&ctx)).wrapping_add(1);",
        "let descriptor = (cookie_of(&ctx) >> 40) as u32;",
    ] {
        let mut mutant = SOURCE.to_string();
        mutant.replace_range(at..at + derivation.len(), mutant_line);
        assert!(
            !ordinary_return_contract(&mutant),
            "mutant {mutant_line} must fail the ordinary-return contract"
        );
    }
}

/// Length END on the modeled path (v0.8.0 keymeta Task 2): the
/// object-branch 648 path stamps the cookie-derived function
/// ordinal into the payload's target function, like the ordinary
/// path. Sync START rows leave it `FUNCTION_NONE`, and the trailer
/// validator refuses a `FUNCTION_NONE` 648 wholesale, losing the
/// completion. The root's length dispatch guarantees a valid length
/// descriptor here; `object_return` reuses its validated
/// `descriptor` local.
#[test]
fn length_end_stamps_the_cookie_derived_function_on_the_modeled_path() {
    const SOURCE: &str = include_str!("../crates/ebpf/src/main.rs");
    fn return_body(source: &str) -> Option<&str> {
        source
            .split_once("fn object_return<const JOURNAL: bool, Record: ReturnPayload>(")
            .map(|(_, tail)| tail)
            .and_then(|tail| tail.split_once("\n}\n").map(|(text, _)| text))
    }
    fn contract(source: &str) -> bool {
        let Some(text) = return_body(source) else {
            return false;
        };
        text.contains("if Record::LENGTH")
            && text.contains("let descriptor = cookie_descriptor(cookie_of(ctx));")
            && text.contains("base.event.target_function).write(descriptor - 1)")
    }
    assert!(
        contract(SOURCE),
        "object_return must derive the descriptor from the cookie and stamp the cookie-derived function on the 648 path"
    );
    let start = SOURCE
        .find("fn object_return<const JOURNAL: bool, Record: ReturnPayload>(")
        .unwrap();
    for marker in [
        "let descriptor = cookie_descriptor(cookie_of(ctx));",
        "base.event.target_function).write(descriptor - 1)",
    ] {
        let tail = SOURCE[start..].replacen(marker, "REMOVED", 1);
        assert!(
            !contract(&format!("{}{}", &SOURCE[..start], tail)),
            "removed {marker}"
        );
    }
}

/// Return-side object descriptor derivation: the ordinary object return
/// copy decodes the descriptor from the attachment cookie for its
/// side-row query and again after the record reservation. The side row's
/// `descriptor_index` agreement refuses a wrong decode (fail closed, no
/// wrong-data path), so the decode spelling itself is pinned: a shifted
/// or offset decode (`>> 40`, `wrapping_add(1)`) makes every valid
/// descriptor wrong and must reduce the exact count.
#[test]
fn object_return_ordinary_derives_the_descriptor_from_the_cookie_twice() {
    const SOURCE: &str = include_str!("../crates/ebpf/src/main.rs");
    const SIGNATURE: &str = "fn object_return_ordinary(";
    const DERIVATION: &str = "let descriptor = cookie_descriptor(cookie_of(ctx));";
    fn return_body(source: &str) -> Option<&str> {
        source
            .split_once(SIGNATURE)
            .map(|(_, tail)| tail)
            .and_then(|tail| tail.split_once("\n}\n").map(|(text, _)| text))
    }
    let Some(text) = return_body(SOURCE) else {
        panic!("object_return_ordinary must exist");
    };
    assert_eq!(
        text.matches(DERIVATION).count(),
        2,
        "both object_return_ordinary descriptor uses must decode the cookie exactly"
    );
    let body_start = SOURCE.find(SIGNATURE).unwrap() + SIGNATURE.len();
    let at = body_start + text.find(DERIVATION).unwrap();
    let mut mutant = SOURCE.to_string();
    mutant.replace_range(at..at + DERIVATION.len(), "REMOVED");
    assert_eq!(
        return_body(&mutant).unwrap().matches(DERIVATION).count(),
        1,
        "removing one ordinary descriptor derivation must reduce the pinned count"
    );
}

/// Length stash lifecycle (v0.8.0 keymeta Task 2): the entry wrapper
/// inserts on retention (overwrite), deletes on both refusals (the
/// zero-mask ordinary refusal and the adapter refusal — a stale row
/// is never trusted) and counts full-map insert failures. The
/// zero-mask arm additionally opens exactly one pending row for a
/// relay outer; ordinary and relay-pending lifecycles stay
/// separate, split at the adapter call. The return wrapper deletes
/// unconditionally (every emission deletes) and counts stamp/layout
/// mismatches on its own cell.
#[test]
fn length_stash_lifecycle_pins_insert_delete_and_failure_counts() {
    const SOURCE: &str = include_str!("../crates/ebpf/src/journal_roots.rs");
    fn body<'a>(source: &'a str, marker: &str) -> Option<&'a str> {
        source
            .split_once(marker)
            .map(|(_, tail)| tail)
            .and_then(|tail| tail.split_once("\n    }\n").map(|(text, _)| text))
    }
    fn stash_contract(source: &str) -> bool {
        let Some(text) = body(source, "    fn stash_length_entry(") else {
            return false;
        };
        // Ordinary and relay-pending lifecycles split at the adapter
        // call: the pending insert precedes it, the retention insert
        // follows it, exactly one each. A missing or doubled
        // insertion on either side fails closed.
        let Some((head, tail)) = text.split_once("adapter_length_entry(") else {
            return false;
        };
        if head.matches("EVIDENCE_START.insert(key, &row, 0)").count() != 1 {
            return false;
        }
        if tail.matches("EVIDENCE_START.insert(key, &row, 0)").count() != 1 {
            return false;
        }
        // The pending insert is gated on the relay row builder: the
        // gate precedes the insert in the zero-mask arm.
        let gate =
            head.find("relay_pending_row(&mut row, descriptor, layout, start_ts_ns.unwrap_or(0))");
        let insert = head.find("EVIDENCE_START.insert(key, &row, 0)");
        if gate.is_none() || insert.is_none() || gate > insert {
            return false;
        }
        // Deletes on both refusals, and one insert-failure counter
        // per insertion (relay-pending and ordinary).
        text.matches("EVIDENCE_START.remove(key)").count() >= 2
            && text
                .matches("bump_evidence(EVIDENCE_LENGTH_INSERT_FAILURES)")
                .count()
                == 2
    }
    fn trailer_contract(source: &str) -> bool {
        let Some(text) = body(source, "    pub(crate) fn length_trailer_for_return(") else {
            return false;
        };
        text.contains("let _ = EVIDENCE_START.remove(key);")
            && text
                .matches("bump_evidence(EVIDENCE_LENGTH_STASH_MISMATCHES)")
                .count()
                >= 2
    }
    assert!(
        stash_contract(SOURCE),
        "stash_length_entry must insert the relay-pending row before the adapter call and the retention row after it, delete on both refusals and bump insert failures twice"
    );
    assert!(
        trailer_contract(SOURCE),
        "length_trailer_for_return must delete unconditionally and bump mismatches"
    );
    const STASH: &str = "    fn stash_length_entry(";
    let stash_start = SOURCE.find(STASH).unwrap();
    let stash_text = body(SOURCE, STASH).unwrap();
    let stash_abs = stash_start + STASH.len();
    // Every lifecycle token must kill from every occurrence inside
    // the stash body: the relay-pending insert and the ordinary
    // retention insert die separately, as do both deletes, both
    // failure bumps and the relay gate. A token with no occurrence
    // fails loudly rather than passing vacuously.
    for marker in [
        "EVIDENCE_START.insert(key, &row, 0)",
        "EVIDENCE_START.remove(key)",
        "bump_evidence(EVIDENCE_LENGTH_INSERT_FAILURES)",
        "relay_pending_row(&mut row, descriptor, layout, start_ts_ns.unwrap_or(0))",
    ] {
        let mut search_from = 0;
        let mut occurrences = 0;
        while let Some(rel) = stash_text[search_from..].find(marker) {
            let abs = stash_abs + search_from + rel;
            let mut mutant = SOURCE.to_string();
            mutant.replace_range(abs..abs + marker.len(), "REMOVED");
            assert!(
                !stash_contract(&mutant),
                "removing {marker} occurrence {occurrences} must fail the stash contract"
            );
            occurrences += 1;
            search_from += rel + marker.len();
        }
        assert!(
            occurrences > 0,
            "marker {marker} must occur in the stash body"
        );
    }
    let trailer_start = SOURCE
        .find("    pub(crate) fn length_trailer_for_return(")
        .unwrap();
    for marker in [
        "let _ = EVIDENCE_START.remove(key);",
        "bump_evidence(EVIDENCE_LENGTH_STASH_MISMATCHES)",
    ] {
        let tail = SOURCE[trailer_start..].replacen(marker, "REMOVED", 1);
        assert!(
            !trailer_contract(&format!("{}{}", &SOURCE[..trailer_start], tail)),
            "removed {marker}"
        );
    }
}

/// Length relay dispatch (fix14): the completed-2 token arm routes
/// a suppressed inner's snapshot to the fill entry; the fill entry
/// admits only relay sources, copies the live row out, fills only a
/// pending row (first accepted fill wins), derives the mask from the
/// descriptor, fetches only through the shared masked call with no
/// other raw reader, shapes through the adapter on the row's stamp
/// and writes the filled row back; the return dispatch sends a
/// relayed outer down the length path and removes a still-pending
/// row so the call completes in base form. The return root and the
/// length trailer are pinned whole, from the `fn` to its matching
/// closing brace: the root keeps the endpoint stack, enters the stop
/// gate, derives the descriptor from the cookie and dispatches on it;
/// the trailer copies and deletes the stash, re-derives the kind from
/// the same cookie and resolves the verdict. Order is load-bearing:
/// the pending row is confirmed before any fetch (no speculative
/// read).
#[test]
fn length_relay_dispatch_pins_token_fill_and_return() {
    const SOURCE: &str = include_str!("../crates/ebpf/src/journal_roots.rs");
    fn body<'a>(source: &'a str, marker: &str) -> Option<&'a str> {
        source
            .split_once(marker)
            .map(|(_, tail)| tail)
            .and_then(|tail| tail.split_once("\n    }\n").map(|(text, _)| text))
    }
    fn in_order(text: &str, tokens: &[&str]) -> bool {
        let mut from = 0;
        for token in tokens {
            let Some(rel) = text[from..].find(token) else {
                return false;
            };
            from += rel + token.len();
        }
        true
    }
    fn dispatch_contract(source: &str) -> bool {
        let Some(text) = body(
            source,
            "    pub fn p11_entry_journal_length(ctx: ProbeContext) -> u32 {",
        ) else {
            return false;
        };
        in_order(
            text,
            &[
                "} else if completed.completed == 2 && completed.reserved == 0 {",
                "relay_length_entry(&ctx, &completed.key, completed.descriptor, layout);",
            ],
        )
    }
    fn fill_contract(source: &str) -> bool {
        let Some(text) = body(source, "    fn relay_length_entry(") else {
            return false;
        };
        const INVOCATION: &str =
            "acquire_length_entry_args!(arg_u64, ctx, layout, mask, words, present);";
        text.matches(INVOCATION).count() == 1
            // No raw reader outside the pinned invocation: no `arg_u64`
            // use of any spelling survives beside the shared call.
            && text.replacen(INVOCATION, "", 1).matches("arg_u64").count() == 0
            && in_order(
                text,
                &[
                    "if !length_relay_source(descriptor) {",
                    "let mut pending = unsafe { *row };",
                    "if pending.ev_flags != EV_FLAG_RELAY_PENDING {",
                    "let mask = length_entry_fetch_mask(descriptor);",
                    "acquire_length_entry_args!(arg_u64, ctx, layout, mask, words, present);",
                    "adapter_length_entry(",
                    "pending.ev_ts_ns,",
                    "if relay_fill(&mut pending, &inner) {",
                    "unsafe { *row = pending };",
                ],
            )
    }
    fn return_contract(source: &str) -> bool {
        let Some(text) = body(
            source,
            "    fn relay_return_relayed(ctx: &RetProbeContext, descriptor: u32) -> bool {",
        ) else {
            return false;
        };
        in_order(
            text,
            &[
                "if length_relay_kind_for_descriptor(descriptor).is_none() {",
                "if relay_row_relayed(unsafe { &*row }) {",
                "return true;",
                "let _ = EVIDENCE_START.remove(&key);",
            ],
        )
    }
    // Whitespace runs collapse to one space, so indentation and line
    // breaks are free inside a pinned body while any inserted, removed
    // or reworded token still fails the exact comparison.
    fn normalized(text: &str) -> String {
        text.split_whitespace().collect::<Vec<_>>().join(" ")
    }
    /// Code tokens only: line comments document the bodies in prose, so
    /// they are dropped before the exact pin. Neither pinned body holds
    /// a string literal or a `/` operator, so `//` always opens a
    /// comment; a future one inside a literal would truncate that line
    /// and fail the pin closed.
    fn code_only(text: &str) -> String {
        text.lines()
            .map(|line| line.split("//").next().unwrap_or(""))
            .collect::<Vec<_>>()
            .join("\n")
    }
    fn matching_brace(text: &str, open: usize) -> Option<usize> {
        let mut depth = 0usize;
        for (index, ch) in text[open..].char_indices() {
            match ch {
                '{' => depth += 1,
                '}' => {
                    depth = depth.checked_sub(1)?;
                    if depth == 0 {
                        return Some(open + index);
                    }
                }
                _ => {}
            }
        }
        None
    }
    /// Whole function body: from the opening brace after the signature
    /// prefix `marker` to its brace-depth-matched close (not the first
    /// `}`: a nested block must not terminate the slice early).
    fn function_body<'a>(source: &'a str, marker: &str) -> Option<&'a str> {
        let at = source.find(marker)?;
        let open = source[at + marker.len()..]
            .find('{')
            .map(|rel| at + marker.len() + rel)?;
        let close = matching_brace(source, open)?;
        Some(&source[open + 1..close])
    }
    const RETURN_ROOT_SIGNATURE: &str =
        "    pub fn p11_return_journal_length(ctx: RetProbeContext) -> u32";
    const LENGTH_TRAILER_SIGNATURE: &str = "    pub(crate) fn length_trailer_for_return(";
    // The whole body of the return root is one expected text, compared
    // for equality after comment stripping and whitespace
    // normalization: the stack keep, the stop gate, the descriptor
    // derived from the cookie, and the dispatch that completes a
    // still-pending relay outer in the base form (releasing the gate and
    // returning) and sends a relayed or kinded one down the length path
    // (releasing the gate there). Every token is load-bearing: the
    // descriptor derivation, every clause, call, gate release and the
    // guarded `return` changes the text.
    fn return_root_contract(source: &str) -> bool {
        const EXPECTED: &str = concat!(
            "keep_endpoint_stack(&ctx); if !stop_gate_enter() { return 0; } ",
            "let descriptor = cookie_descriptor(cookie_of(&ctx)); ",
            "if length_kind_for_descriptor(descriptor).is_none() && !relay_return_relayed(&ctx, descriptor) { ",
            "let rc = p11_return_impl::<true, false>(ctx); stop_gate_leave(); return rc; } ",
            "let rc = p11_return_impl::<true, true>(ctx); stop_gate_leave(); rc"
        );
        let Some(text) = function_body(source, RETURN_ROOT_SIGNATURE) else {
            return false;
        };
        normalized(&code_only(text)) == EXPECTED
    }
    // The whole body of the length trailer is one expected text, the
    // same way: the unconditional stash copy and delete, the descriptor
    // re-derived from the same cookie, the kind resolved from it with
    // the fail-closed scalar fallback, the unavailable verdicts for a
    // missing row and a refused join, the explicit START null branch
    // (never an `as_ref().map` chain, which the verifier rejects), the
    // adapter call and the mismatch bump.
    fn length_trailer_contract(source: &str) -> bool {
        const EXPECTED: &str = concat!(
            "let stash = EVIDENCE_START.get_ptr(key).map(|row| unsafe { *row }); ",
            "let _ = EVIDENCE_START.remove(key); ",
            "let descriptor = cookie_descriptor(cookie_of(ctx)); ",
            "let kind = length_endpoint_kind(descriptor).unwrap_or(LENGTH_KIND_SCELL); ",
            "let Some(stash) = stash else { return length_trailer_for_verdict(kind, LengthReturnVerdict::Unavailable); }; ",
            "if !joined { return length_trailer_for_verdict(kind, LengthReturnVerdict::Unavailable); } ",
            "let start = unsafe { p11_owner_start_get(key, 0) }; ",
            "if start.is_null() { bump_evidence(EVIDENCE_LENGTH_STASH_MISMATCHES); ",
            "return length_trailer_for_verdict(kind, LengthReturnVerdict::StashMismatch); } ",
            "let verdict = adapter_length_return( &stash, Some(unsafe { (*start).ts_ns }), rv, layout, joined, BpfReader, ); ",
            "if verdict == LengthReturnVerdict::StashMismatch { bump_evidence(EVIDENCE_LENGTH_STASH_MISMATCHES); } ",
            "length_trailer_for_verdict(kind, verdict)"
        );
        let Some(text) = function_body(source, LENGTH_TRAILER_SIGNATURE) else {
            return false;
        };
        normalized(&code_only(text)) == EXPECTED
    }
    assert!(
        dispatch_contract(SOURCE),
        "p11_entry_journal_length must route completed-2 tokens to relay_length_entry"
    );
    assert!(
        fill_contract(SOURCE),
        "relay_length_entry must gate on source and pending row, copy the live row out, derive the mask from the descriptor, fetch once through the shared call with no other raw reader, shape through the adapter on the row stamp, fill first-wins and write the row back"
    );
    assert!(
        return_contract(SOURCE),
        "relay_return_relayed must gate on relay kind, take the length path when relayed and remove a still-pending row"
    );
    assert!(
        return_root_contract(SOURCE),
        "p11_return_journal_length must be exactly: keep the endpoint stack, enter the stop gate, derive the descriptor from the cookie, dispatch on `length_kind_for_descriptor(descriptor).is_none() && !relay_return_relayed(&ctx, descriptor)` - completing a still-pending relay outer in the base form with `p11_return_impl::<true, false>`, releasing the stop gate and returning - and send a relayed or kinded one down the length path with `p11_return_impl::<true, true>` and one gate release"
    );
    assert!(
        length_trailer_contract(SOURCE),
        "length_trailer_for_return must be exactly: copy and delete the stash row, re-derive the descriptor from the cookie, resolve the kind with the fail-closed scalar fallback, resolve unavailable for a missing row and a refused join, null-check the START pointer explicitly (never an as_ref().map chain), call the adapter and bump a stash mismatch"
    );
    const ENTRY_ROOT: &str = "    pub fn p11_entry_journal_length(ctx: ProbeContext) -> u32 {";
    const FILL: &str = "    fn relay_length_entry(";
    const RETURN: &str =
        "    fn relay_return_relayed(ctx: &RetProbeContext, descriptor: u32) -> bool {";
    for (body_marker, contract, marker) in [
        (
            ENTRY_ROOT,
            dispatch_contract as fn(&str) -> bool,
            "} else if completed.completed == 2 && completed.reserved == 0 {",
        ),
        (
            ENTRY_ROOT,
            dispatch_contract as fn(&str) -> bool,
            "relay_length_entry(&ctx, &completed.key, completed.descriptor, layout);",
        ),
        (
            FILL,
            fill_contract as fn(&str) -> bool,
            "if !length_relay_source(descriptor) {",
        ),
        (
            FILL,
            fill_contract as fn(&str) -> bool,
            "let mut pending = unsafe { *row };",
        ),
        (
            FILL,
            fill_contract as fn(&str) -> bool,
            "if pending.ev_flags != EV_FLAG_RELAY_PENDING {",
        ),
        (
            FILL,
            fill_contract as fn(&str) -> bool,
            "let mask = length_entry_fetch_mask(descriptor);",
        ),
        (
            FILL,
            fill_contract as fn(&str) -> bool,
            "acquire_length_entry_args!(arg_u64, ctx, layout, mask, words, present);",
        ),
        (
            FILL,
            fill_contract as fn(&str) -> bool,
            "adapter_length_entry(",
        ),
        (FILL, fill_contract as fn(&str) -> bool, "pending.ev_ts_ns,"),
        (
            FILL,
            fill_contract as fn(&str) -> bool,
            "if relay_fill(&mut pending, &inner) {",
        ),
        (
            FILL,
            fill_contract as fn(&str) -> bool,
            "unsafe { *row = pending };",
        ),
        (
            RETURN,
            return_contract as fn(&str) -> bool,
            "if length_relay_kind_for_descriptor(descriptor).is_none() {",
        ),
        (
            RETURN,
            return_contract as fn(&str) -> bool,
            "if relay_row_relayed(unsafe { &*row }) {",
        ),
        (RETURN, return_contract as fn(&str) -> bool, "return true;"),
        (
            RETURN,
            return_contract as fn(&str) -> bool,
            "let _ = EVIDENCE_START.remove(&key);",
        ),
    ] {
        let start = SOURCE.find(body_marker).unwrap();
        let text = body(SOURCE, body_marker).unwrap();
        let abs = start + body_marker.len();
        let mut search_from = 0;
        let mut occurrences = 0;
        while let Some(rel) = text[search_from..].find(marker) {
            let at = abs + search_from + rel;
            let mut mutant = SOURCE.to_string();
            mutant.replace_range(at..at + marker.len(), "REMOVED");
            assert!(
                !contract(&mutant),
                "removing {marker} occurrence {occurrences} must fail the relay contract"
            );
            occurrences += 1;
            search_from += rel + marker.len();
        }
        assert!(occurrences > 0, "marker {marker} must occur");
    }
    // Every token of both whole-body pins must kill from every
    // occurrence inside its function, the descriptor derivations
    // included: an in-function edit that leaves the token elsewhere
    // still changes the exact text.
    for (signature, contract, marker) in [
        (
            RETURN_ROOT_SIGNATURE,
            return_root_contract as fn(&str) -> bool,
            "let descriptor = cookie_descriptor(cookie_of(&ctx));",
        ),
        (
            RETURN_ROOT_SIGNATURE,
            return_root_contract as fn(&str) -> bool,
            "if length_kind_for_descriptor(descriptor).is_none()",
        ),
        (
            RETURN_ROOT_SIGNATURE,
            return_root_contract as fn(&str) -> bool,
            "&& !relay_return_relayed(&ctx, descriptor)",
        ),
        (
            RETURN_ROOT_SIGNATURE,
            return_root_contract as fn(&str) -> bool,
            "let rc = p11_return_impl::<true, false>(ctx);",
        ),
        (
            RETURN_ROOT_SIGNATURE,
            return_root_contract as fn(&str) -> bool,
            "let rc = p11_return_impl::<true, true>(ctx);",
        ),
        (
            RETURN_ROOT_SIGNATURE,
            return_root_contract as fn(&str) -> bool,
            "stop_gate_leave();",
        ),
        (
            RETURN_ROOT_SIGNATURE,
            return_root_contract as fn(&str) -> bool,
            "return rc;",
        ),
        (
            LENGTH_TRAILER_SIGNATURE,
            length_trailer_contract as fn(&str) -> bool,
            "let descriptor = cookie_descriptor(cookie_of(ctx));",
        ),
        (
            LENGTH_TRAILER_SIGNATURE,
            length_trailer_contract as fn(&str) -> bool,
            "length_endpoint_kind(descriptor).unwrap_or(LENGTH_KIND_SCELL)",
        ),
        (
            LENGTH_TRAILER_SIGNATURE,
            length_trailer_contract as fn(&str) -> bool,
            "let _ = EVIDENCE_START.remove(key);",
        ),
        (
            LENGTH_TRAILER_SIGNATURE,
            length_trailer_contract as fn(&str) -> bool,
            "start.is_null()",
        ),
        (
            LENGTH_TRAILER_SIGNATURE,
            length_trailer_contract as fn(&str) -> bool,
            "bump_evidence(EVIDENCE_LENGTH_STASH_MISMATCHES)",
        ),
    ] {
        let text = function_body(SOURCE, signature).unwrap();
        let text_start = text.as_ptr() as usize - SOURCE.as_ptr() as usize;
        let mut search_from = 0;
        let mut occurrences = 0;
        while let Some(rel) = text[search_from..].find(marker) {
            let at = text_start + search_from + rel;
            let mut mutant = SOURCE.to_string();
            mutant.replace_range(at..at + marker.len(), "REMOVED");
            assert!(
                !contract(&mutant),
                "removing {marker} occurrence {occurrences} must fail its whole-body contract"
            );
            occurrences += 1;
            search_from += rel + marker.len();
        }
        assert!(occurrences > 0, "marker {marker} must occur");
    }
    // A pending check moved below the shared fetch (speculative read
    // before the row is confirmed pending) must fail the fill
    // contract even though every token is still present.
    let fill_start = SOURCE.find(FILL).unwrap();
    let fill_text = body(SOURCE, FILL).unwrap();
    let pending_block =
        "        if pending.ev_flags != EV_FLAG_RELAY_PENDING {\n            return;\n        }\n";
    let fetch_line =
        "        acquire_length_entry_args!(arg_u64, ctx, layout, mask, words, present);\n";
    assert_eq!(fill_text.matches(pending_block).count(), 1);
    assert_eq!(fill_text.matches(fetch_line).count(), 1);
    let moved = fill_text.replacen(pending_block, "", 1).replacen(
        fetch_line,
        &format!("{fetch_line}{pending_block}"),
        1,
    );
    assert_eq!(moved.len(), fill_text.len());
    assert!(
        moved.find(fetch_line).unwrap() < moved.find(pending_block).unwrap(),
        "the swap mutant must place the fetch before the pending check"
    );
    let abs = fill_start + FILL.len();
    let mutant = format!(
        "{}{}{}",
        &SOURCE[..abs],
        moved,
        &SOURCE[abs + fill_text.len()..]
    );
    assert!(
        !fill_contract(&mutant),
        "a pending check below the shared fetch must fail the fill contract"
    );
    // Swapped return dispatches must fail the whole-body return contract
    // even though every token is still present: the guarded call is the
    // base form and the fall-through is the length path.
    let return_text = function_body(SOURCE, RETURN_ROOT_SIGNATURE).unwrap();
    let base_call = "let rc = p11_return_impl::<true, false>(ctx);";
    let length_call = "let rc = p11_return_impl::<true, true>(ctx);";
    assert_eq!(return_text.matches(base_call).count(), 1);
    assert_eq!(return_text.matches(length_call).count(), 1);
    let swapped = return_text
        .replacen(base_call, "SWAPPED", 1)
        .replacen(length_call, base_call, 1)
        .replacen("SWAPPED", length_call, 1);
    let return_abs = return_text.as_ptr() as usize - SOURCE.as_ptr() as usize;
    let mutant = format!(
        "{}{}{}",
        &SOURCE[..return_abs],
        swapped,
        &SOURCE[return_abs + return_text.len()..]
    );
    assert!(
        !return_root_contract(&mutant),
        "a swapped return dispatch must fail the whole-body return contract"
    );
}

/// Length stash on unemitted modeled returns (v0.8.0 keymeta Task 2):
/// an object-branch return that never emits never resolves its
/// trailer (which deletes), so it abandons the stash row; otherwise
/// the row lingers until key reuse or stop scrub.
#[test]
fn length_object_return_abandons_the_stash_when_unemitted() {
    const SOURCE: &str = include_str!("../crates/ebpf/src/main.rs");
    fn return_body(source: &str) -> Option<&str> {
        source
            .split_once("fn object_return<const JOURNAL: bool, Record: ReturnPayload>(")
            .map(|(_, tail)| tail)
            .and_then(|tail| tail.split_once("\n}\n").map(|(text, _)| text))
    }
    fn contract(source: &str) -> bool {
        let Some(text) = return_body(source) else {
            return false;
        };
        text.contains("if Record::LENGTH && !emitted")
            && text.contains("length_return_abandon(&key)")
    }
    assert!(
        contract(SOURCE),
        "object_return must abandon the stash when LENGTH and !emitted"
    );
    let start = SOURCE
        .find("fn object_return<const JOURNAL: bool, Record: ReturnPayload>(")
        .unwrap();
    let marker = "if Record::LENGTH && !emitted";
    let tail = SOURCE[start..].replacen(marker, "REMOVED", 1);
    assert!(
        !contract(&format!("{}{}", &SOURCE[..start], tail)),
        "removed {marker}"
    );
}

/// Length stash on identity-refused returns (v0.8.0 keymeta Task 2):
/// a length call that passes entry identity and meets a remap before
/// return retires START with the identity reason; the stash row must
/// go with it (abandoned under `Record::LENGTH`), or the stranded
/// row lingers until key reuse or stop scrub and the terminal-clear
/// contract fails. Both return halves — the ordinary journal half
/// and the modeled object half — abandon in that arm.
#[test]
fn length_identity_refusal_abandons_the_stash_on_both_halves() {
    const ROOTS: &str = include_str!("../crates/ebpf/src/journal_roots.rs");
    const MAIN: &str = include_str!("../crates/ebpf/src/main.rs");
    fn body<'a>(source: &'a str, marker: &str, end: &str) -> Option<&'a str> {
        source
            .split_once(marker)
            .map(|(_, tail)| tail)
            .and_then(|tail| tail.split_once(end).map(|(text, _)| text))
    }
    fn arm_abandons(text: &str) -> bool {
        let Some(identity) = text.find("!image_pair_matches") else {
            return false;
        };
        let Some(facts) = text[identity..].find("capture_return_facts") else {
            return false;
        };
        let arm = &text[identity..identity + facts];
        arm.contains("if Record::LENGTH") && arm.contains("length_return_abandon(&key)")
    }
    fn ordinary_contract(source: &str) -> bool {
        let Some(text) = body(
            source,
            "    pub(crate) fn ordinary_return<Record: ReturnPayload>(",
            "\n    }\n",
        ) else {
            return false;
        };
        arm_abandons(text)
    }
    fn modeled_contract(source: &str) -> bool {
        let Some(text) = body(
            source,
            "fn object_return<const JOURNAL: bool, Record: ReturnPayload>(",
            "\n}\n",
        ) else {
            return false;
        };
        arm_abandons(text)
    }
    assert!(
        ordinary_contract(ROOTS),
        "ordinary_return must abandon the stash in its identity-refusal arm"
    );
    assert!(
        modeled_contract(MAIN),
        "object_return must abandon the stash in its identity-refusal arm"
    );
    // Non-vacuity: removing the identity-arm abandon breaks the
    // contract. The removal targets the identity arm specifically
    // (the aggregate gate above it abandons too, so a first-match
    // removal would prove nothing).
    let start = ROOTS
        .find("    pub(crate) fn ordinary_return<Record: ReturnPayload>(")
        .unwrap();
    let marker = "length_return_abandon(&key)";
    let identity = ROOTS[start..].find("!image_pair_matches").unwrap() + start;
    let abandon = ROOTS[identity..].find(marker).unwrap() + identity;
    let mutated = format!(
        "{}REMOVED{}",
        &ROOTS[..abandon],
        &ROOTS[abandon + marker.len()..]
    );
    assert!(
        !ordinary_contract(&mutated),
        "removed ordinary identity abandon"
    );
}
