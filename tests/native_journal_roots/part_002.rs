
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
    const SOURCE: &str = include_str!("../../crates/ebpf/src/journal_roots.rs");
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
    const ROOTS: &str = include_str!("../../crates/ebpf/src/journal_roots.rs");
    const MAIN: &str = include_str!("../../crates/ebpf/src/main.rs");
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
