//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! RED controls for the counted-helper construction: each test feeds
//! a mutant snippet through the census, a body verifier or the
//! main.rs sweep and asserts the refusal. A control that stops
//! failing means the rule went blind. Snippets only parse; nothing
//! here typechecks, so undeclared map and cell names are fine.

use std::collections::{BTreeMap, HashSet};

use super::counted::{census_file, sweep_main};
use super::counted_bodies::{verify_live_pop, verify_reserve_discovery, verify_stash_info_counted};
use super::counted_tables::OccKind;

/// Census violations for a snippet with no helper context.
fn census_violations(snippet: &str) -> Vec<String> {
    census_file(snippet, "mutant.rs", &HashSet::new()).1
}

/// Census occurrences for a snippet with no helper context.
fn census_occs(snippet: &str) -> BTreeMap<String, Vec<OccKind>> {
    census_file(snippet, "mutant.rs", &HashSet::new()).0
}

/// Body-verifier violations for a snippet function.
fn body_violations(snippet: &str, verify: fn(&syn::ItemFn) -> Vec<String>) -> Vec<String> {
    let func: syn::ItemFn =
        syn::parse_str(snippet).unwrap_or_else(|err| panic!("parse mutant: {err}"));
    verify(&func)
}

#[test]
fn red_raw_insert_outside_helper() {
    let bad = census_violations("fn rogue() { INFO_START.insert(&key, &row, 0); }");
    assert_eq!(bad.len(), 1, "one refusal: {bad:#?}");
    assert!(
        bad[0].contains("raw INFO_START.insert"),
        "says what: {bad:#?}"
    );
}

#[test]
fn red_raw_helper_call_refused() {
    let bad = census_violations(
        "fn rogue() { unsafe { helpers::bpf_map_update_elem(&INFO_START, &key, &row, 0); } }",
    );
    assert_eq!(bad.len(), 1, "one refusal: {bad:#?}");
    assert!(
        bad[0].contains("raw helper bpf_map_update_elem"),
        "says what: {bad:#?}"
    );
}

#[test]
fn red_raw_helper_use_alias_refused() {
    // A `use ... as` binding would let the call dodge the path
    // rule, so the import itself refuses.
    let bad = census_violations(
        "use aya_ebpf::helpers::bpf_ringbuf_reserve as reserve_any;\nfn rogue() { let _ = reserve_any; }",
    );
    assert_eq!(bad.len(), 1, "one refusal: {bad:#?}");
    assert!(
        bad[0].contains("use of raw helper bpf_ringbuf_reserve"),
        "says what: {bad:#?}"
    );
}

#[test]
fn red_aliased_map_refused() {
    // The allowlist names (function, map, method, args): an alias
    // receiver matches no row, so the op refuses even in the
    // allowlisted function.
    let bad = census_violations("fn live_pop() { let m = INFO_LIVE; let _ = m.remove(&key); }");
    assert_eq!(bad.len(), 1, "alias refuses: {bad:#?}");
    assert!(bad[0].contains("raw m.remove"), "names the alias: {bad:#?}");
}

#[test]
fn allow_paren_receiver_same_shape_censused() {
    // Negative control: parens change neither the shape match nor
    // the census — the op still records exactly once.
    let occs = census_occs("fn live_pop() { let _ = (INFO_LIVE).remove(&key); }");
    assert_eq!(
        occs.get("live_pop"),
        Some(&vec![OccKind::Raw {
            map: "INFO_LIVE".to_string(),
            op: "remove".to_string(),
        }]),
        "paren op censused: {occs:#?}"
    );
    assert!(census_violations("fn live_pop() { let _ = (INFO_LIVE).remove(&key); }").is_empty());
}

#[test]
fn red_bump_callable_refused() {
    let bad = census_violations("fn rogue() { bump_info_evidence(cell_of(3)); }");
    assert_eq!(bad.len(), 1, "callable counter refuses: {bad:#?}");
}

#[test]
fn bump_cell_recorded_verbatim() {
    // Mechanism check: a wrong cell records under its own text, so
    // the pinned table (which has no such row) mismatches. The
    // table does this work; the census never normalizes.
    let occs = census_occs("fn rogue() { bump_info_evidence(SOME_OTHER_CELL); }");
    assert_eq!(
        occs.get("rogue"),
        Some(&vec![OccKind::Bump("SOME_OTHER_CELL".to_string())]),
        "wrong cell kept verbatim: {occs:#?}"
    );
}

#[test]
fn red_macro_refused() {
    let bad = census_violations("fn rogue() { emit_stuff!(); }");
    assert!(
        bad.iter().any(|v| v.contains("macro")),
        "macro refuses: {bad:#?}"
    );
}

#[test]
fn red_nested_fn_refused() {
    let bad = census_violations("fn rogue() { fn inner() {} }");
    assert!(
        bad.iter().any(|v| v.contains("nested item")),
        "nested fn refuses: {bad:#?}"
    );
}

#[test]
fn red_duplicate_fn_refused() {
    let bad = census_violations("fn rogue() {} fn rogue() {}");
    assert!(
        bad.iter().any(|v| v.contains("duplicate function")),
        "duplicate refuses: {bad:#?}"
    );
}

#[test]
fn red_compensating_occurrence() {
    // Both shapes are rule-clean (allowlisted shapes, no
    // violations): only the occurrence census tells three removes
    // from two, so a dropped delete compensated nowhere still
    // mismatches the pinned sequence.
    let three = "fn p11_info_return() {
        let _ = INFO_START.remove(&key);
        let _ = INFO_START.remove(&key);
        let _ = INFO_START.remove(&key);
    }";
    let two = "fn p11_info_return() {
        let _ = INFO_START.remove(&key);
        let _ = INFO_START.remove(&key);
    }";
    assert!(census_violations(three).is_empty());
    assert!(census_violations(two).is_empty());
    assert_ne!(
        census_occs(three),
        census_occs(two),
        "the census sees multiplicity"
    );
    assert_eq!(census_occs(two)["p11_info_return"].len(), 2);
    assert_eq!(census_occs(three)["p11_info_return"].len(), 3);
}

/// The real stash body with the push-arm bump deleted (the F4
/// counter-removal mutant at snippet level).
const STASH_NO_PUSH_BUMP: &str = r#"#[inline(always)]
fn stash_info_counted(key: StartKey, row: InfoStart) {
    let live = live_key(key.pid_tgid);
    let mut set = INFO_LIVE
        .get_ptr(&live)
        .map(|row| unsafe { *row })
        .unwrap_or_default();
    if !set.push_slot(key.slot) {
        return;
    }
    if INFO_LIVE.insert(&live, &set, 0).is_err() {
        bump_info_evidence(INFO_EVIDENCE_INSERT_FAILURES);
        return;
    }
    if INFO_START.get_ptr(&key).is_some() {
        bump_info_evidence(INFO_EVIDENCE_NESTED_OVERWRITES);
    }
    if INFO_START.insert(&key, &row, 0).is_err() {
        live_pop(key.pid_tgid, key.slot);
        bump_info_evidence(INFO_EVIDENCE_INSERT_FAILURES);
    }
}"#;

/// The real stash body with the nested-overwrite counter swapped
/// for the insert-failure counter (the F4 counter-swap mutant).
const STASH_SWAPPED_COUNTER: &str = r#"#[inline(always)]
fn stash_info_counted(key: StartKey, row: InfoStart) {
    let live = live_key(key.pid_tgid);
    let mut set = INFO_LIVE
        .get_ptr(&live)
        .map(|row| unsafe { *row })
        .unwrap_or_default();
    if !set.push_slot(key.slot) {
        bump_info_evidence(INFO_EVIDENCE_INSERT_FAILURES);
        return;
    }
    if INFO_LIVE.insert(&live, &set, 0).is_err() {
        bump_info_evidence(INFO_EVIDENCE_INSERT_FAILURES);
        return;
    }
    if INFO_START.get_ptr(&key).is_some() {
        bump_info_evidence(INFO_EVIDENCE_INSERT_FAILURES);
    }
    if INFO_START.insert(&key, &row, 0).is_err() {
        live_pop(key.pid_tgid, key.slot);
        bump_info_evidence(INFO_EVIDENCE_INSERT_FAILURES);
    }
}"#;

#[test]
fn red_stash_body_missing_bump() {
    let bad = body_violations(STASH_NO_PUSH_BUMP, verify_stash_info_counted);
    assert_eq!(bad.len(), 1, "one refusal: {bad:#?}");
    assert!(bad[0].contains("statement 2"), "names the arm: {bad:#?}");
}

#[test]
fn red_stash_body_swapped_counter() {
    let bad = body_violations(STASH_SWAPPED_COUNTER, verify_stash_info_counted);
    assert_eq!(bad.len(), 1, "one refusal: {bad:#?}");
    assert!(bad[0].contains("statement 4"), "names the arm: {bad:#?}");
}

#[test]
fn red_stash_body_missing_inline() {
    let mutant = STASH_SWAPPED_COUNTER
        .replacen("#[inline(always)]\n", "", 1)
        .replace(
            "bump_info_evidence(INFO_EVIDENCE_INSERT_FAILURES);\n    }\n    if INFO_START.insert",
            "bump_info_evidence(INFO_EVIDENCE_NESTED_OVERWRITES);\n    }\n    if INFO_START.insert",
        );
    let bad = body_violations(&mutant, verify_stash_info_counted);
    assert_eq!(
        bad,
        vec!["stash_info_counted: missing pinned inline attribute"]
    );
}

/// The real pop body with the retire arms flipped (empty inserts,
/// nonempty removes).
const LIVE_POP_FLIPPED: &str = r#"#[inline(never)]
fn live_pop(pid_tgid: u64, endpoint: u32) {
    let key = live_key(pid_tgid);
    let Some(mut set) = INFO_LIVE.get_ptr(&key).map(|row| unsafe { *row }) else {
        return;
    };
    set.pop_top_if(endpoint);
    if set.is_empty() {
        let _ = INFO_LIVE.insert(&key, &set, 0);
    } else {
        let _ = INFO_LIVE.remove(&key);
    }
}"#;

#[test]
fn red_live_pop_arm_flip() {
    let bad = body_violations(LIVE_POP_FLIPPED, verify_live_pop);
    assert_eq!(bad.len(), 1, "one refusal: {bad:#?}");
    assert!(bad[0].contains("statement 3"), "names the arm: {bad:#?}");
}

/// A reserve helper whose zero stores skip word 1 (the generative
/// store check must fail on the gap, not just the count).
const RESERVE_STORE_GAP: &str = r#"#[inline(always)]
fn reserve_discovery() -> Option<RingBufEntry<DiscoveryRecord>> {
    let Some(mut entry) = DISCOVERY.reserve::<DiscoveryRecord>(0) else {
        bump_discovery_counter(DISCOVERY_COUNTER_RING_LOSS);
        return None;
    };
    let raw = entry.as_mut_ptr();
    let words = raw.cast::<u64>();
    unsafe {
        core::ptr::write_volatile(words.add(0), 0u64);
        core::ptr::write_volatile(words.add(2), 0u64);
    }
    Some(entry)
}"#;

#[test]
fn red_reserve_discovery_store_gap() {
    let bad = body_violations(RESERVE_STORE_GAP, verify_reserve_discovery);
    assert!(
        bad.iter().any(|v| v.contains("zero store 1")),
        "names the gap: {bad:#?}"
    );
}

#[test]
fn red_sweep_flags_stray_discovery() {
    let snippet = r#"static DISCOVERY: RingBuf = RingBuf::with_byte_size(1, 0);
fn reserve_discovery() {
    let _ = DISCOVERY.reserve::<u8>(0);
}
fn rogue() {
    let _ = DISCOVERY.reserve::<u8>(0);
}"#;
    let (bad, reserve) = sweep_main(snippet);
    assert!(reserve.is_some(), "reserve still extracts");
    assert_eq!(bad.len(), 1, "one refusal: {bad:#?}");
    assert!(bad[0].contains("main.rs:6"), "names the line: {bad:#?}");
}

#[test]
fn allow_sweep_comment_and_string() {
    // Negative control: comments and strings never lex as idents.
    let snippet = "static DISCOVERY: RingBuf = RingBuf::with_byte_size(1, 0);\n\
        // the DISCOVERY map lives here\n\
        fn reserve_discovery() { let _ = \"DISCOVERY\"; }\n";
    let (bad, reserve) = sweep_main(snippet);
    assert!(bad.is_empty(), "prose never trips: {bad:#?}");
    assert!(reserve.is_some(), "reserve still extracts");
}

#[test]
fn red_ufcs_insert_refused() {
    // UFCS spelling of a mutating op refuses: the method
    // spelling is canonical and never allowlisted as UFCS.
    let bad = census_violations("fn rogue() { HashMap::insert(&INFO_START, &key, &row); }");
    assert_eq!(bad.len(), 1, "one refusal: {bad:#?}");
    assert!(
        bad[0].contains("(UFCS spelling)"),
        "names the spelling: {bad:#?}"
    );
}

#[test]
fn red_ringbuf_output_refused() {
    // `bpf_ringbuf_output` drops the record on a full ring: it
    // is not on the helper allowlist and refuses.
    let bad =
        census_violations("fn rogue() { unsafe { helpers::bpf_ringbuf_output(&INFO, &rec, 0); } }");
    assert_eq!(bad.len(), 1, "one refusal: {bad:#?}");
    assert!(
        bad[0].contains("raw helper bpf_ringbuf_output"),
        "says what: {bad:#?}"
    );
}

#[test]
fn red_reserve_bytes_refused() {
    // `reserve_bytes` lowers to `bpf_ringbuf_reserve`: the same
    // ring loss channel under another name, refused raw.
    let bad = census_violations("fn rogue() { INFO.reserve_bytes(64); }");
    assert_eq!(bad.len(), 1, "one refusal: {bad:#?}");
    assert!(
        bad[0].contains("raw INFO.reserve_bytes"),
        "says what: {bad:#?}"
    );
}

#[test]
fn red_nested_mod_refused() {
    let bad = census_violations("fn rogue() { mod inner {} }");
    assert!(
        bad.iter().any(|v| v.contains("nested item")),
        "nested mod refuses: {bad:#?}"
    );
}

#[test]
fn red_get_ptr_mut_on_counted_refused() {
    // In-place value writes need `get_ptr_mut` on the counted
    // map itself: only `get_ptr` reads pass, everything else on
    // a counted receiver refuses.
    let bad = census_violations("fn rogue() { INFO_START.get_ptr_mut(&key); }");
    assert_eq!(bad.len(), 1, "one refusal: {bad:#?}");
    assert!(
        bad[0].contains("unallowlisted map method INFO_START.get_ptr_mut"),
        "says what: {bad:#?}"
    );
}

#[test]
fn red_const_fnptr_refused() {
    // A top-level const initializer can smuggle a raw helper
    // path as a function value: initializer paths are walked.
    let bad = census_violations("const F: fn() = helpers::bpf_map_update_elem;");
    assert_eq!(bad.len(), 1, "one refusal: {bad:#?}");
    assert!(
        bad[0].contains("raw helper bpf_map_update_elem"),
        "says what: {bad:#?}"
    );
}

#[test]
fn red_const_alias_mention_visible() {
    // A counted map borrowed into another static's initializer
    // records as an `item` mention: table drift refuses.
    let files = BTreeMap::from([(
        "mutant.rs".to_string(),
        "const P: &u8 = &INFO_START;".to_string(),
    )]);
    let mentions = super::mention_collect::collect_mentions(&files, &HashSet::new());
    assert!(
        mentions
            .iter()
            .any(|m| m.ident == "INFO_START" && m.role == "item"),
        "const-alias mention invisible: {mentions:#?}"
    );
}

#[test]
fn red_fn_pointer_mention_visible() {
    // A counted map taken as a function value (`let f =
    // INFO_START.insert;`) is still a mention the collector
    // must see: blindness here would hide the call from the
    // mention table.
    let files = BTreeMap::from([(
        "mutant.rs".to_string(),
        "fn rogue() { let f = INFO_START.insert; let _ = f; }".to_string(),
    )]);
    let mentions = super::mention_collect::collect_mentions(&files, &HashSet::new());
    assert!(
        mentions.iter().any(|m| m.ident == "INFO_START"),
        "fn-pointer mention invisible: {mentions:#?}"
    );
}
