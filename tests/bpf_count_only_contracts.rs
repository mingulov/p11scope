//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! In-place count-only switch pairing: the entry stores the slot's
//! `SLOT_COUNT_ONLY` bit in `CallStart`, and every return-side
//! consumer resolves that stored bit — never a live re-read. A
//! userspace flip between entry and return must not split the call.

#[path = "../src/test_support/split_sources.rs"]
mod split_sources;

fn fn_body(source: &str, name: &str) -> String {
    let start = source.find(name).unwrap_or_else(|| panic!("{name} exists"));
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
    let tail = body.replacen("semantics.lifecycle == lifecycle::OPEN_SESSION", "true", 1);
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

/// Sanctioned reattach transition: `replace_targets` clears the
/// slot's count-only cell before the new link goes live, so a
/// downgraded slot can return to semantic capture. The clear
/// precedes the attach; uncleared slots refuse instead of attaching
/// over a set cell.
#[test]
fn replace_targets_clears_the_count_only_cell_before_reattach() {
    fn body_of(source: &str) -> String {
        let start = source
            .find("    pub fn replace_targets(")
            .expect("replace_targets exists");
        let tail = &source[start..];
        let end = tail.find("\n    }\n").expect("replace_targets ends") + "\n    }".len();
        tail[..end].to_string()
    }
    fn contract(source: &str, body: &str) -> bool {
        if !source.contains("const SLOT_COUNT_ONLY_CLEARED: u32 = 0;") {
            return false;
        }
        let Some(clear) = body.find("clear_count_only_switches(&mut self.ebpf, replace)") else {
            return false;
        };
        let Some(attach) = body.find("attach_targets(") else {
            return false;
        };
        clear < attach
    }
    let source = split_sources::read("src/attach.rs").to_owned();
    let body = body_of(&source);
    assert!(
        contract(&source, &body),
        "replace_targets must clear count-only cells before reattaching"
    );
    // A replacement without the clear must fail.
    let tail = body.replacen(
        "clear_count_only_switches(&mut self.ebpf, replace)",
        "REMOVED",
        1,
    );
    assert!(!contract(&source, &tail), "a replacement without the clear");
    // A replacement without the cleared-state constant must fail.
    let tail = source.replacen("const SLOT_COUNT_ONLY_CLEARED: u32 = 0;", "REMOVED", 1);
    assert!(
        !contract(&tail, &body),
        "a replacement without the cleared-state constant"
    );
}

/// Stale-switch rebuild guard: a survivor retained semantic over a
/// set count-only cell refuses its reattach during a partial
/// multi-group rebuild instead of silently running count-only. The
/// refusal names the set switch; downgraded (descriptor 0)
/// survivors stay admitted.
#[test]
fn rebuild_refuses_semantic_survivors_over_a_set_switch() {
    fn body_of(source: &str) -> String {
        let start = source
            .find("    fn rebuild_affected_groups(")
            .expect("rebuild_affected_groups exists");
        let tail = &source[start..];
        let end = tail.find("\n    }\n").expect("rebuild ends") + "\n    }".len();
        tail[..end].to_string()
    }
    fn contract(body: &str) -> bool {
        body.contains("\"SLOT_COUNT_ONLY\"")
            && body.contains("count-only switch is set for a semantic reattach")
    }
    let source = split_sources::read("src/attach.rs").to_owned();
    let body = body_of(&source);
    assert!(
        contract(&body),
        "rebuild_affected_groups must refuse semantic survivors over a set switch"
    );
    // A rebuild without the switch gate must fail.
    let tail = body.replacen("\"SLOT_COUNT_ONLY\"", "REMOVED", 1);
    assert!(!contract(&tail), "a rebuild without the switch gate");
    // A rebuild without the named refusal must fail.
    let tail = body.replacen(
        "count-only switch is set for a semantic reattach",
        "REMOVED",
        1,
    );
    assert!(!contract(&tail), "a rebuild without the named refusal");
}

/// Length dispatch shape: the length return dispatches on the
/// cookie descriptor alone — misrouted endpoints degrade to the base
/// flow, while narrowed endpoints keep their length links and take
/// the length path with an unavailable trailer (their entry stashes
/// nothing). No switch check in the dispatch: the return facts
/// resolve the entry's stored bit instead.
#[test]
fn length_return_dispatches_on_the_cookie_descriptor_alone() {
    fn body_of(source: &str) -> String {
        let start = source
            .find("    pub fn p11_return_journal_length(")
            .expect("p11_return_journal_length exists");
        let tail = &source[start..];
        let end = tail.find("\n    }\n").expect("return ends") + "\n    }".len();
        tail[..end].to_string()
    }
    fn is_code(line: &str) -> bool {
        !line.trim_start().starts_with("//")
    }
    fn contract(body: &str) -> bool {
        if !body.contains("length_kind_for_descriptor(descriptor)") {
            return false;
        }
        !body.lines().any(|line| {
            is_code(line) && (line.contains("slot_count_only") || line.contains("switched"))
        })
    }
    let source =
        std::fs::read_to_string("crates/ebpf/src/journal_roots.rs").expect("read journal roots");
    let body = body_of(&source);
    assert!(
        contract(&body),
        "p11_return_journal_length must dispatch on the cookie descriptor alone"
    );
    // A dispatch without the cookie-descriptor check must fail.
    let tail = body.replacen("length_kind_for_descriptor(descriptor)", "REMOVED", 1);
    assert!(!contract(&tail), "a dispatch without the descriptor check");
    // A dispatch that consults the switch must fail: the return facts
    // own the stored bit, not the dispatch.
    let mut tail = body.clone();
    tail.push_str("\n    let _ = slot_count_only(slot_of(ctx));\n");
    assert!(!contract(&tail), "a dispatch that consults the live switch");
}

/// Stash-row layout drift must fail the build, not the test run:
/// `EvidenceStart` and `InfoStart` carry compile-time size and
/// offset assertions at module level, like `InfoTrailer` already
/// does. The `#[cfg(test)]` layout tests stay as the readable
/// specification; these pins prove the build-time guards exist.
#[test]
fn stash_rows_carry_compile_time_layout_asserts() {
    fn contract(source: &str) -> bool {
        let Some((head, _)) = source.split_once("#[cfg(test)]") else {
            return false;
        };
        for marker in [
            "assert!(core::mem::size_of::<EvidenceStart>() == 32)",
            "assert!(core::mem::offset_of!(EvidenceStart, ev_flags)",
            "assert!(core::mem::size_of::<InfoStart>() == 32)",
            "assert!(core::mem::offset_of!(InfoStart, reserved)",
        ] {
            if !head.contains(marker) {
                return false;
            }
        }
        true
    }
    let source =
        std::fs::read_to_string("crates/ebpf-common/src/object_flow.rs").expect("read flow source");
    assert!(
        contract(&source),
        "EvidenceStart and InfoStart need module-level layout asserts"
    );
    // A build without the EvidenceStart asserts must fail.
    let tail = source.replacen("size_of::<EvidenceStart>()", "size_of::<REMOVED>()", 1);
    assert!(
        !contract(&tail),
        "a build without the EvidenceStart size assert"
    );
    // A build without the InfoStart asserts must fail.
    let tail = source.replacen("size_of::<InfoStart>()", "size_of::<REMOVED>()", 1);
    assert!(
        !contract(&tail),
        "a build without the InfoStart size assert"
    );
}

/// Armed-gate shape: the Detailed entry reads the switch cell
/// only when the session armed count-only narrowing at load. Unarmed
/// sessions — everything today, since downgrade has no production
/// writer — pay zero switch lookups: the flags word is already in
/// hand, so the gate is one test on a live scalar.
#[test]
fn entry_gates_the_switch_read_behind_the_armed_bit() {
    fn contract(body: &str) -> bool {
        let Some(gate) = body.find("FLAG_COUNT_ONLY_ARMED") else {
            return false;
        };
        let Some(read) = body.find("slot_count_only(slot)") else {
            return false;
        };
        gate < read
    }
    let source =
        std::fs::read_to_string("crates/ebpf/src/main.rs").expect("read Detailed BPF source");
    let body = fn_body(&source, "fn p11_entry_impl");
    assert!(
        contract(&body),
        "p11_entry_impl must gate its switch read behind the armed bit"
    );
    // An entry without the armed gate must fail.
    let tail = body.replacen("flags & FLAG_COUNT_ONLY_ARMED != 0 && ", "", 1);
    assert!(!contract(&tail), "an entry without the armed gate");
    // An entry without the live read must fail.
    let tail = body.replacen("slot_count_only(slot)", "false", 1);
    assert!(!contract(&tail), "an armed entry without the live read");
}

/// Unarmed sessions refuse in-place downgrade by name before any
/// map write, falling back to the detach+replace path: the BPF entry
/// of an unarmed session never reads the switch, so narrowing there
/// would silently disagree with userspace metadata.
#[test]
fn downgrade_in_place_refuses_when_unarmed() {
    fn body_of(source: &str) -> String {
        let start = source
            .find("    pub fn downgrade_in_place(")
            .expect("downgrade_in_place exists");
        let tail = &source[start..];
        let end = tail.find("\n    }\n").expect("downgrade ends") + "\n    }".len();
        tail[..end].to_string()
    }
    fn contract(body: &str) -> bool {
        let Some(armed) = body.find("count_only_armed") else {
            return false;
        };
        let Some(eligible) = body.find("let mut eligible") else {
            return false;
        };
        body.contains("SwitchNotArmed") && armed < eligible
    }
    let source = split_sources::read("src/attach.rs").to_owned();
    let body = body_of(&source);
    assert!(
        contract(&body),
        "downgrade_in_place must refuse unarmed sessions before any write"
    );
    // A downgrade without the armed check must fail.
    let tail = body.replacen("count_only_armed", "REMOVED", 1);
    assert!(!contract(&tail), "a downgrade without the armed check");
    // A downgrade without the named refusal must fail.
    let tail = body.replacen("SwitchNotArmed", "REMOVED", 1);
    assert!(!contract(&tail), "a downgrade without the named refusal");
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
