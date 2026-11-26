//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! In-place count-only switch pairing: the entry stores the slot's
//! `SLOT_COUNT_ONLY` bit in `CallStart`, and every return-side
//! consumer resolves that stored bit — never a live re-read. A
//! userspace flip between entry and return must not split the call.

fn fn_body(source: &str, name: &str) -> String {
    let start = source
        .find(name)
        .unwrap_or_else(|| panic!("{name} exists"));
    let tail = &source[start..];
    let end = tail.find("\n}\n").expect("function ends") + "\n}".len();
    tail[..end].to_string()
}

fn is_code(line: &str) -> bool {
    !line.trim_start().starts_with("//")
}

/// The entry reads the live switch cell once and stores the bit in
/// `CallStart` for the return: the store takes the entry's
/// `count_only` local, never a fresh cell read.
#[test]
fn entry_stores_the_count_only_bit_for_the_return() {
    fn contract(body: &str) -> bool {
        let live = body.find("slot_count_only(slot)");
        let stored = body.find("capture::switched_flag(count_only)");
        match (live, stored) {
            (Some(live), Some(stored)) => live < stored,
            _ => false,
        }
    }
    let source =
        std::fs::read_to_string("crates/ebpf/src/main.rs").expect("read Detailed BPF source");
    let body = fn_body(&source, "fn p11_entry_impl");
    assert!(
        contract(&body),
        "p11_entry_impl must read the live switch once and store the entry bit"
    );
    // An entry that stores nothing must fail.
    let tail = body.replacen("capture::switched_flag(count_only)", "0", 1);
    assert!(!contract(&tail), "an entry that stores no bit");
    // An entry that stores a fresh re-read instead of its observed
    // bit must fail: the flip window reopens.
    let tail = body.replacen(
        "capture::switched_flag(count_only)",
        "capture::switched_flag(slot_count_only(slot))",
        1,
    );
    assert!(
        !contract(&tail),
        "an entry that stores a fresh re-read instead of its bit"
    );
    // An entry without the live read must fail.
    let tail = body.replacen("slot_count_only(slot)", "false", 1);
    assert!(!contract(&tail), "an entry without the live switch read");
}

/// The return resolves the entry's stored bit: no live re-read
/// anywhere in the shared return-facts builder, the emitted capture
/// word masks the transport bit out, and both gated scalars (the
/// open-session handle, the async id) still key off the resolved
/// semantics.
#[test]
fn return_uses_the_entry_stored_bit_never_a_re_read() {
    fn contract(body: &str) -> bool {
        if body
            .lines()
            .any(|line| is_code(line) && line.contains("slot_count_only"))
        {
            return false;
        }
        if !body.contains("capture::switched_at_entry(start.capture)") {
            return false;
        }
        if !body.lines().any(|line| {
            is_code(line)
                && line.trim_start()
                    == "let mut capture_flags = capture::without_switch_bit(start.capture);"
        }) {
            return false;
        }
        body.contains("semantics.lifecycle == lifecycle::OPEN_SESSION")
            && body.contains("async_get_id_fact(")
    }
    let source =
        std::fs::read_to_string("crates/ebpf/src/main.rs").expect("read Detailed BPF source");
    let body = fn_body(&source, "fn capture_return_facts");
    assert!(
        contract(&body),
        "capture_return_facts must resolve the entry bit with no re-read \
         and mask it from the emitted capture word"
    );
    // A return-side re-read must fail.
    let mut tail = body.clone();
    tail.push_str("\n    let _ = slot_count_only(slot_of(ctx));\n");
    assert!(!contract(&tail), "a return with a live switch re-read");
    // A return that ignores the stored bit must fail.
    let tail = body.replacen(
        "capture::switched_at_entry(start.capture)",
        "slot_count_only(slot_of(ctx))",
        1,
    );
    assert!(
        !contract(&tail),
        "a return that resolves a re-read instead of the stored bit"
    );
    // An unmasked capture word must fail: the transport bit leaks.
    let tail = body.replacen(
        "let mut capture_flags = capture::without_switch_bit(start.capture);",
        "let mut capture_flags = start.capture;",
        1,
    );
    assert!(!contract(&tail), "a return that emits the transport bit");
    // A return that stops gating the open-session handle read on the
    // resolved semantics must fail.
    let tail = body.replacen(
        "semantics.lifecycle == lifecycle::OPEN_SESSION",
        "true",
        1,
    );
    assert!(
        !contract(&tail),
        "a return that reads the handle regardless of the entry bit"
    );
    // A return that stops gating the async-id read on the resolved
    // semantics must fail.
    let tail = body.replacen("async_get_id_fact(", "REMOVED(", 1);
    assert!(
        !contract(&tail),
        "a return that reads the async id regardless of the entry bit"
    );
}

/// The template-pair continuation narrows with the bit the pair
/// entry stored in START, never a re-read: the flip window the old
/// comment named closes by threading the bit through.
#[test]
fn template_continuation_uses_the_entry_stored_bit() {
    fn contract(body: &str) -> bool {
        if body
            .lines()
            .any(|line| is_code(line) && line.contains("slot_count_only"))
        {
            return false;
        }
        body.contains("switched_at_entry(start.capture)")
    }
    let source =
        std::fs::read_to_string("crates/ebpf/src/main.rs").expect("read Detailed BPF source");
    let body = fn_body(&source, "fn p11_entry_template_second_impl");
    assert!(
        contract(&body),
        "the template continuation must resolve the entry bit with no re-read"
    );
    // A continuation-side re-read must fail.
    let mut tail = body.clone();
    tail.push_str("\n    let _ = slot_count_only(slot);\n");
    assert!(
        !contract(&tail),
        "a continuation with a live switch re-read"
    );
    // A continuation that ignores the stored bit must fail.
    let tail = body.replacen("switched_at_entry(start.capture)", "REMOVED", 1);
    assert!(
        !contract(&tail),
        "a continuation that ignores the stored bit"
    );
}
