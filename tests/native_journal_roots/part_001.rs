
/// In-place downgrade (A′): only a switched slot's BEGIN decision
/// consults the narrowed arm — `begin()` takes the slot's switch bit
/// and decides through the shared pure `begin_action`, so a planned
/// descriptor-0 call (switch unset) keeps today's Gap path while a
/// downgraded call never re-enters the capture-failure arm. The
/// frozen `begin_decision` contract in `records` stays untouched.
#[test]
fn switched_calls_decide_begin_through_the_narrowed_arm() {
    const SOURCE: &str = include_str!("../../crates/ebpf/src/journal_roots.rs");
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
    const SOURCE: &str = include_str!("../../crates/ebpf/src/journal_roots.rs");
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
    const SOURCE: &str = include_str!("../../crates/ebpf-common/src/object_flow.rs");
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
    const SOURCE: &str = include_str!("../../crates/ebpf/src/journal_roots.rs");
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
    const SOURCE: &str = include_str!("../../crates/ebpf/src/journal_roots.rs");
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
    const SOURCE: &str = include_str!("../../crates/ebpf/src/main.rs");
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
    const SOURCE: &str = include_str!("../../crates/ebpf/src/main.rs");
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
    const SOURCE: &str = include_str!("../../crates/ebpf/src/journal_roots.rs");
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
