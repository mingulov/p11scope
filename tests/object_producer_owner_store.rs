//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! H7 slice B: bounded object-call custody in the native owner.
//!
//! The native owner allocates, binds, scrubs and deletes one 432-byte
//! subordinate row per required object call; exec/exit roots report cleanup
//! failure to the checked fault cell before lifecycle bookkeeping. These
//! tests drive the real native fixture plus the real compiled object; no
//! model stands in for either.

use std::path::{Path, PathBuf};
use std::process::Command;

#[path = "support/object_owner_fixture.rs"]
mod owner_fixture;

fn embedded_object(directory: &Path) -> PathBuf {
    let object = directory.join("p11scope-ebpf");
    std::fs::write(&object, p11scope::EBPF_OBJECT).expect("write actual embedded BPF object");
    object
}

fn run_object_checker(object: &Path, mode: &str) -> String {
    let output = Command::new("python3")
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(["-I", "-c", OBJECT_CHECKER])
        .arg(object)
        .arg(mode)
        .output()
        .expect("inspect actual object custody");
    assert!(
        output.status.success(),
        "object custody {mode} failed: {}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn source_between<'a>(source: &'a str, start: &str, end: &str) -> &'a str {
    let from = source
        .find(start)
        .unwrap_or_else(|| panic!("missing source marker {start:?}"));
    let rest = &source[from + start.len()..];
    let until = rest
        .find(end)
        .unwrap_or_else(|| panic!("missing source marker {end:?}"));
    &rest[..until]
}

#[test]
fn object_producer_owner_terminal_matrix() {
    owner_fixture::run_object_subcommand(
        "object_producer_owner_terminal_matrix",
        "object custody terminal matrix passed",
    );
}

#[test]
fn object_seeded_start_construction_preserves_immutable_binding() {
    owner_fixture::run_object_subcommand(
        "object_seeded_start_construction",
        "seeded START construction passed",
    );
}

#[test]
fn object_aggregate_start_preserves_zero_image_marker_and_padding() {
    owner_fixture::run_object_subcommand(
        "object_aggregate_start_construction",
        "aggregate START construction passed",
    );
}

#[test]
fn object_seeded_start_failures_preserve_cleanup_authority() {
    owner_fixture::run_object_subcommand(
        "object_seeded_start_failures",
        "seeded START failure controls passed",
    );
}

#[test]
fn object_seeded_start_emitted_caller_and_causal_mutations() {
    let directory = tempfile::tempdir().expect("seeded START emitted caller");
    let object = embedded_object(directory.path());
    let output = Command::new("python3")
        .args(["-I", "tests/python/test_entry_object.py", "--seeded-object"])
        .arg(object)
        .arg("EntryObjectTests.test_seeded_start_caller_contract")
        .output()
        .expect("run actual seeded START caller and mutations");
    let result = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "seeded START caller: {result}");
    assert!(result.contains("Ran 1 test"), "zero selection: {result}");
    assert!(!result.contains("skipped"), "skipped proof: {result}");
}

#[test]
fn object_producer_side_state_n_and_n_plus_one() {
    owner_fixture::run_object_subcommand(
        "object_producer_side_state_n_and_n_plus_one",
        "object custody side state passed",
    );
}

#[test]
fn object_producer_missing_side_state_faults_before_return() {
    owner_fixture::run_object_subcommand(
        "object_producer_missing_side_state_faults_before_return",
        "object custody missing side state passed",
    );
    let directory = tempfile::tempdir().expect("temporary object custody return check");
    let object = embedded_object(directory.path());
    let report = run_object_checker(&object, "return-fault");
    println!("{report}");
    // Missing/mismatched side state permits no new target read and no
    // successful object tail: the ready/agreement queries fault before
    // the 608-byte reservation, and emission reads only run between a
    // successful reservation and the drain retire. Query plus retire
    // stays the drain: a monolithic native drain would nest one level
    // deeper than the 512-byte call-chain budget allows, so its name
    // must stay out of the drain. (Slice D moves the retire after
    // emission; the pre-read fault arms keep their position ahead of
    // every target read.)
    let source = std::fs::read_to_string("crates/ebpf/src/main.rs").expect("read BPF return root");
    let returned = source_between(
        &source,
        "fn p11_return_impl<const JOURNAL: bool, const LENGTH: bool>(ctx: RetProbeContext) -> u32 {",
        "pub extern \"C\" fn p11_link_fork_allowed",
    );
    assert!(
        !returned.contains("p11_object_return_remove"),
        "no monolithic native drain: query plus retire fits the chain budget"
    );
    // Each return implementation is bounded separately: the ordinary
    // half, the monomorphic ordinary object copy and the generic
    // (journal) object copy. The whole-region counts below guard
    // against added sites; every site is justified in its own copy.
    let ordinary = source_between(&source, "fn ordinary_return(", "fn object_return_ordinary(");
    let object_ordinary = source_between(
        &source,
        "fn object_return_ordinary(",
        "fn object_return<const JOURNAL: bool, Record: ReturnPayload>(",
    );
    let object = source_between(
        &source,
        "fn object_return<const JOURNAL: bool, Record: ReturnPayload>(",
        "pub extern \"C\" fn p11_link_fork_allowed",
    );
    assert_eq!(
        ordinary.matches("owned_start_remove(&key, true)").count(),
        1,
        "ordinary retires once before accounting"
    );
    assert_eq!(
        ordinary.matches("EVENTS.reserve").count(),
        1,
        "ordinary keeps its single 368-byte reservation"
    );
    for (name, body, retire, reserve, arms) in [
        (
            "ordinary object copy",
            object_ordinary,
            "owned_start_remove(&key, true)",
            "reserve::<ObjectEventRecord>",
            7,
        ),
        (
            "generic object copy",
            object,
            "start_remove_for::<JOURNAL>",
            "reserve::<Record>",
            8,
        ),
    ] {
        let query = body
            .find("p11_object_side_get(&key, descriptor, 0)")
            .unwrap_or_else(|| panic!("{name} must query the side row before retiring"));
        let agree = body
            .find("row.descriptor_index == descriptor")
            .unwrap_or_else(|| panic!("{name} drain must check attached-descriptor agreement"));
        let abi = body
            .find("row.layout == 0 || u32::from(row.layout) == layout_code")
            .unwrap_or_else(|| panic!("{name} drain must check retained-ABI agreement"));
        // Ready, agreement, aggregate, image, reserve-failure,
        // continuity-gate and emission arms each retire through the
        // copy's own removal (the generic copy adds the journal
        // flag-conversion arm); the other removal form must not leak in.
        assert_eq!(
            body.matches(retire).count(),
            arms,
            "{name} must retire at each of its {arms} arms"
        );
        let other = if retire.starts_with("owned") {
            "start_remove_for::<"
        } else {
            "owned_start_remove("
        };
        assert!(
            !body.contains(other),
            "{name} must not use the other copy's removal"
        );
        let drain_retire = body
            .rfind(retire)
            .unwrap_or_else(|| panic!("{name} emission arm retires"));
        assert!(
            query < drain_retire,
            "{name} drain must query before retiring (retire deletes the row)"
        );
        let fault = body
            .find("p11_object_fault()")
            .unwrap_or_else(|| panic!("{name} failed settle must fault"));
        let reserve = body
            .find(reserve)
            .unwrap_or_else(|| panic!("{name} slice D reserves the complete object record"));
        let fill = body
            .find("object_fill_return(")
            .unwrap_or_else(|| panic!("{name} emission fills after the reservation"));
        assert!(
            query < reserve && agree < reserve && abi < reserve && fault < reserve,
            "{name}: queries, agreement and fault must precede the object reservation"
        );
        assert!(
            reserve < fill && fill < drain_retire,
            "{name}: emission reads run between reservation and retire"
        );
        assert_eq!(
            body.matches("EVENTS.reserve").count(),
            1,
            "{name} reserves exactly its own object record form"
        );
    }
    // No-new-site guards: 1 ordinary + 7 + 8 retire sites, 3 reserves.
    assert_eq!(
        returned.matches("owned_start_remove(&key, true)").count()
            + returned.matches("start_remove_for::<JOURNAL>").count(),
        16,
        "ordinary plus both object copies retire at every documented arm"
    );
    // Slice D emits the completed tail behind the required-object
    // marker: ordinary calls keep their single 368-byte reservation.
    assert_eq!(
        returned.matches("EVENTS.reserve").count(),
        3,
        "return reserves exactly the ordinary and the two object record forms"
    );
}

#[test]
fn object_producer_scalar_scope_flags_preserve_authority_discriminant() {
    use p11scope_ebpf_common::{
        FLAG_CGROUP_FILTER, FLAG_COUNT_ONLY_ARMED, FLAG_PAUSE_ENABLED, FLAG_PID_FILTER,
        FLAG_POLICY_AGGREGATE, FLAG_POLICY_ALLOWLISTED, FLAG_POLICY_UNSAFE_UNVALIDATED_METADATA,
        FLAG_SYSTEM_FILTER, FLAG_TRACK_SHORT_LIVED, valid_config,
    };
    let source = std::fs::read_to_string("crates/ebpf/src/main.rs").expect("BPF scope source");
    let word = source_between(&source, "fn scope_flags_word() -> u64 {", "\n}\n");
    let option = source_between(&source, "fn scope_flags() -> Option<u64> {", "\n}\n");
    assert_eq!(
        word.matches("scope_auth()").count(),
        1,
        "one real authority query"
    );
    assert_eq!(
        option.matches("scope_flags_word()").count(),
        1,
        "one scalar query"
    );
    let auth = source_between(
        &source,
        "fn scope_auth() -> Option<ScopeAuth> {",
        "fn scope_flags_word()",
    );
    assert!(auth.find("valid_config(flags)").unwrap() < auth.find("Some(ScopeAuth").unwrap());
    let mut valid = Vec::new();
    for scope in [FLAG_PID_FILTER, FLAG_CGROUP_FILTER, FLAG_SYSTEM_FILTER] {
        for policy in [
            FLAG_POLICY_ALLOWLISTED,
            FLAG_POLICY_AGGREGATE,
            FLAG_POLICY_UNSAFE_UNVALIDATED_METADATA,
        ] {
            valid.push(scope | policy);
            valid.push(scope | policy | FLAG_TRACK_SHORT_LIVED);
            valid.push(scope | policy | FLAG_COUNT_ONLY_ARMED);
            valid.push(scope | policy | FLAG_TRACK_SHORT_LIVED | FLAG_COUNT_ONLY_ARMED);
            // Run-tree sessions pause the owned child beside a cgroup
            // scope; system scope never pauses.
            if scope != FLAG_SYSTEM_FILTER {
                valid.push(scope | policy | FLAG_PAUSE_ENABLED);
                valid.push(scope | policy | FLAG_PAUSE_ENABLED | FLAG_TRACK_SHORT_LIVED);
                valid.push(scope | policy | FLAG_PAUSE_ENABLED | FLAG_COUNT_ONLY_ARMED);
                valid.push(
                    scope
                        | policy
                        | FLAG_PAUSE_ENABLED
                        | FLAG_TRACK_SHORT_LIVED
                        | FLAG_COUNT_ONLY_ARMED,
                );
            }
        }
    }
    // Independent finite configuration oracle, including every unknown bit.
    assert!(!valid_config(0));
    for flags in (0..1024).chain((10..64).map(|bit| (1u64 << bit) | valid[0])) {
        assert_eq!(
            valid_config(flags),
            valid.contains(&flags),
            "flags={flags:#x}"
        );
    }
    assert!(valid.iter().all(|flags| *flags != 0));
    let fields = source_between(&source, "struct ScopeAuth {", "\n}\n");
    let mut harness =
        String::from("#![allow(dead_code)]\n#[derive(Clone, Copy)]\nstruct ScopeAuth {");
    harness.push_str(fields);
    harness.push_str("\n}\nfn scope_flags_word() -> u64 {");
    harness.push_str(word);
    harness.push_str("\n}\nfn scope_flags() -> Option<u64> {");
    harness.push_str(option);
    harness.push_str("\n}\n");
    harness.push_str(
        &r#"
use std::sync::{Mutex, atomic::{AtomicUsize, Ordering}};
static AUTH: Mutex<Option<ScopeAuth>> = Mutex::new(None);
static CALLS: AtomicUsize = AtomicUsize::new(0);
fn scope_auth() -> Option<ScopeAuth> {
    CALLS.fetch_add(1, Ordering::SeqCst);
    *AUTH.lock().unwrap()
}
fn set(flags: Option<u64>) {
    *AUTH.lock().unwrap() = flags.map(|flags| ScopeAuth {
        flags, tgid: 73, _pad: 0, generation_token: u64::MAX,
    });
    CALLS.store(0, Ordering::SeqCst);
}
fn main() {
    set(None);
    assert_eq!(scope_flags_word(), 0);
    assert_eq!(CALLS.load(Ordering::SeqCst), 1);
    set(None);
    assert_eq!(scope_flags(), None);
    assert_eq!(CALLS.load(Ordering::SeqCst), 1);
    for flags in __VALID__.into_iter().chain([0, 1u64 << 63, u64::MAX]) {
        // Synthetic high words test representation only; real scope_auth
        // refuses them through valid_config before returning a receipt.
        set(Some(flags));
        assert_eq!(scope_flags_word(), flags);
        assert_eq!(CALLS.load(Ordering::SeqCst), 1);
        set(Some(flags));
        assert_eq!(scope_flags(), if flags == 0 { None } else { Some(flags) });
        assert_eq!(CALLS.load(Ordering::SeqCst), 1);
    }
}
"#
        .replace("__VALID__", &format!("{valid:?}")),
    );
    let directory = tempfile::tempdir().expect("actual scalar scope wrapper fixture");
    let input = directory.path().join("scope.rs");
    let binary = directory.path().join("scope");
    std::fs::write(&input, harness).expect("write actual wrapper bodies");
    let output = Command::new("rustc")
        .arg(format!(
            "+{}",
            std::fs::read_to_string(".release-rust-version")
                .expect("release compiler pin")
                .trim()
        ))
        .arg("--edition=2024")
        .arg(&input)
        .arg("-o")
        .arg(&binary)
        .output()
        .expect("compile actual wrappers");
    assert!(
        output.status.success(),
        "scope wrappers: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        Command::new(binary)
            .status()
            .expect("run actual wrappers")
            .success()
    );
}

#[test]
fn object_producer_return_branches_preserve_owned_lifetimes() {
    let source = std::fs::read_to_string("crates/ebpf/src/main.rs").expect("BPF return source");
    let dispatch = source_between(
        &source,
        "fn p11_return_impl<const JOURNAL: bool, const LENGTH: bool>(ctx: RetProbeContext) -> u32 {",
        "struct ReturnAccounting",
    );
    let whole_dispatch = dispatch;
    let ordinary_at = dispatch
        .rfind("    if unsafe { (*start).object_required } == 0 {")
        .expect("ordinary monomorphic dispatch");
    // The journal-roots dispatch above keeps the generic body for the
    // journal instantiation only; the monomorphic tail below routes the
    // ordinary lane. Each dispatch is bounded separately.
    let journal_dispatch = &dispatch[..ordinary_at];
    assert!(
        journal_dispatch.contains(
            "if JOURNAL {\n        return if unsafe { (*start).object_required } == 0 {\n            if LENGTH {\n                journal_roots::program::ordinary_return::<JournalEndLength>(\n                    ctx, &key, start, flags, layout,\n                )\n            } else {\n                journal_roots::program::ordinary_return::<JournalEndFull>(\n                    ctx, &key, start, flags, layout,\n                )\n            }\n        } else if LENGTH {\n            object_return::<true, JournalEndLength>(ctx, &key, start, flags, layout)\n        } else {\n            object_return::<true, p11scope_ebpf_common::object_journal::JournalEndFull>(\n                ctx, &key, start, flags, layout,\n            )\n        };\n    }"
        ),
        "journal dispatch must tail-route through a plain else to the journal instantiation"
    );
    for half in [
        "journal_roots::program::ordinary_return::<JournalEndFull>(",
        "journal_roots::program::ordinary_return::<JournalEndLength>(",
        "object_return::<true, p11scope_ebpf_common::object_journal::JournalEndFull>(",
        "object_return::<true, JournalEndLength>(",
    ] {
        assert_eq!(
            journal_dispatch.matches(half).count(),
            1,
            "journal dispatch must call {half} exactly once with the live pointer"
        );
    }
    assert!(
        !whole_dispatch.contains("object_return::<false"),
        "no false-specialized generic call site may remain at dispatch"
    );
    let dispatch = &dispatch[ordinary_at..];
    // The outlined halves gap a lost in-scope call at their own arms, in
    // place at depth 3 inside return's 512-byte chain. The dispatcher
    // still owns no lifetime: it only tail-routes to the two halves and
    // consumes no lost code, keeping the 6.1/5.15 verifier shape. The
    // object half is the monomorphic ordinary copy: the generic body is
    // retained for the journal instantiation only (see above).
    assert!(
        dispatch.contains(
            "if unsafe { (*start).object_required } == 0 {\n        ordinary_return(ctx, &key, start, flags, layout)\n    } else {\n        object_return_ordinary(ctx, &key, start, flags, layout)\n    }"
        ),
        "dispatcher must tail-route ordinary and object calls through a plain else"
    );
    for half in [
        "ordinary_return(ctx, &key, start, flags, layout)",
        "object_return_ordinary(ctx, &key, start, flags, layout)",
    ] {
        assert_eq!(
            dispatch.matches(half).count(),
            1,
            "dispatcher must call {half} exactly once with the live pointer"
        );
        assert!(
            !dispatch.contains(&format!("{half} != 0")),
            "dispatcher must not consume a lost code from {half}"
        );
    }
    // Mutant control: an object call nested inside the ordinary arm still
    // matches the old unindented anchor and both exact-once counts, so only
    // the 4-space anchor above catches it.
    let nested = dispatch.replacen(
        "\n    } else {\n        object_return_ordinary(ctx, &key, start, flags, layout)\n    }",
        "\n        } else {\n        object_return_ordinary(ctx, &key, start, flags, layout)\n        }",
        1,
    );
    assert_ne!(nested, dispatch, "nesting mutant must change the dispatch");
    assert!(
        nested
            .contains("} else {\n        object_return_ordinary(ctx, &key, start, flags, layout)"),
        "nesting mutant must stay on target for the unindented anchor"
    );
    assert_eq!(
        nested
            .matches("ordinary_return(ctx, &key, start, flags, layout)")
            .count(),
        1,
        "nesting mutant must keep the ordinary count"
    );
    assert_eq!(
        nested
            .matches("object_return_ordinary(ctx, &key, start, flags, layout)")
            .count(),
        1,
        "nesting mutant must keep the object count"
    );
    assert!(
        !nested.contains(
            "if unsafe { (*start).object_required } == 0 {\n        ordinary_return(ctx, &key, start, flags, layout)\n    } else {"
        ),
        "nesting mutant must be caught by the 4-space anchor"
    );
    for forbidden in [
        "EVENTS.reserve",
        "account_return(",
        "capture_return_facts::<",
        "let Some(&start)",
    ] {
        assert!(
            !whole_dispatch.contains(forbidden),
            "dispatcher must not {forbidden}"
        );
    }
    let ordinary = source_between(&source, "fn ordinary_return(", "fn object_return_ordinary(");
    let snapshot = ordinary
        .find("let start = unsafe { *start };")
        .expect("ordinary snapshot");
    let retire = ordinary
        .find("owned_start_remove(&key, true)")
        .expect("ordinary retirement");
    let account = ordinary
        .find("account_return(")
        .expect("ordinary accounting");
    let reads = ordinary
        .find("capture_return_facts::<")
        .expect("ordinary private reads");
    assert!(snapshot < retire && retire < account && account < reads);
    let object_ordinary = source_between(
        &source,
        "fn object_return_ordinary(",
        "fn object_return<const JOURNAL: bool, Record: ReturnPayload>(",
    );
    let object = source_between(
        &source,
        "fn object_return<const JOURNAL: bool, Record: ReturnPayload>(",
        "pub extern \"C\" fn p11_link_fork_allowed",
    );
    // Both object-return copies keep the same owned lifetime: raw START
    // only, in-place initialization, one checked terminal retirement,
    // submit after retirement, no reads past it.
    for (name, body) in [("ordinary copy", object_ordinary), ("generic copy", object)] {
        assert!(
            !body.contains("let start = unsafe { *start }"),
            "{name} must retain only live raw START"
        );
        assert!(
            !body.contains("let ev = Event"),
            "{name} fills the reservation directly"
        );
        let fill = body
            .find("fill_call_event(")
            .unwrap_or_else(|| panic!("{name} in-place initialization"));
        let retire = body
            .find("emission_finalize(")
            .unwrap_or_else(|| panic!("{name} checked terminal retirement"));
        let submit = body
            .find("entry.submit(0)")
            .unwrap_or_else(|| panic!("{name} submit only after retirement"));
        assert!(fill < retire && retire < submit);
        for forbidden in [
            "(*start)",
            "&*start",
            "p11_object_side_get",
            "fill_call_event(",
        ] {
            assert!(
                !body[retire..].contains(forbidden),
                "{name}: no {forbidden} after terminal retirement"
            );
        }
    }
}

/// The two object-return implementations evolve together: the
/// monomorphic ordinary copy keeps the verifier-friendly linear shape
/// while the generic copy keeps the journal lifetime optimisation.
/// Both run the same ordered semantic skeleton; their differences are
/// exactly the documented list below. A semantic edit to one copy must
/// update the other (or this contract with a reviewed reason):
/// recombining the shapes would reopen the v6.1 verifier/stack
/// tradeoff the split resolves.
#[test]
fn object_return_copies_keep_shared_skeleton_and_documented_differences() {
    let source = std::fs::read_to_string("crates/ebpf/src/main.rs").expect("BPF return source");
    let object_ordinary = source_between(
        &source,
        "fn object_return_ordinary(",
        "fn object_return<const JOURNAL: bool, Record: ReturnPayload>(",
    );
    let object = source_between(
        &source,
        "fn object_return<const JOURNAL: bool, Record: ReturnPayload>(",
        "pub extern \"C\" fn p11_link_fork_allowed",
    );
    // Both copies stay outlined: the split's stack/verifier tradeoff
    // depends on neither body inlining into the return root.
    for (name, definition) in [
        ("ordinary copy", "fn object_return_ordinary("),
        (
            "generic copy",
            "fn object_return<const JOURNAL: bool, Record: ReturnPayload>(",
        ),
    ] {
        let at = source
            .find(definition)
            .unwrap_or_else(|| panic!("{name} definition"));
        let window = &source[at.saturating_sub(400)..at];
        assert!(
            window.contains("#[inline(never)]"),
            "{name} must stay #[inline(never)]"
        );
        assert!(
            window.contains("#[cfg(not(feature = \"inventory-only\"))]"),
            "{name} must keep its inventory-only exclusion"
        );
    }
    // Shared skeleton: the same semantic stages in the same order.
    // Successive finds (not whole-body contains) pin the order.
    let skeleton = [
        "p11_object_side_get(&key, descriptor, 1)",
        "row.descriptor_index == descriptor",
        "FLAG_POLICY_AGGREGATE",
        "p11_link_current_identity",
        "capture_return_facts::<",
        "EVENTS.reserve",
        "fill_call_event(",
        "p11_instance_return(&key,",
        "continuity_joins(",
        "preserve_refused_base(",
        "entry.discard(0)",
        "object_fill_return(",
        "object_tail_fill(",
        "object_emit_find(",
        "object_emit_get_attributes(",
        "emission_finalize(",
        "entry.submit(0)",
    ];
    for (name, body) in [("ordinary copy", object_ordinary), ("generic copy", object)] {
        let mut offset = 0;
        for stage in skeleton {
            let at = body[offset..]
                .find(stage)
                .unwrap_or_else(|| panic!("{name} skeleton must reach {stage}"));
            offset += at + stage.len();
        }
    }
    // Documented difference 1: removal helper. The ordinary copy
    // retires through the owned removal; the generic copy through the
    // journal-parameterized removal with per-arm reasons. The generic
    // copy's eighth site is the journal flag-conversion refusal arm
    // (difference 5): the Option-returning journal completion can
    // refuse after emission, and the un-submittable reservation then
    // retires like a lost result.
    assert_eq!(
        object_ordinary
            .matches("owned_start_remove(&key, true)")
            .count(),
        7,
        "ordinary copy retires through the owned removal only"
    );
    assert!(
        !object_ordinary.contains("start_remove_for::<"),
        "ordinary copy must not use the journal removal"
    );
    assert_eq!(
        object.matches("start_remove_for::<JOURNAL>").count(),
        8,
        "generic copy retires through the journal removal only"
    );
    assert!(
        !object.contains("owned_start_remove("),
        "generic copy must not use the owned removal"
    );
    // Documented difference 2: reservation type. The ordinary copy
    // reserves the concrete record; the generic copy reserves through
    // its Record parameter.
    assert_eq!(
        object_ordinary
            .matches("EVENTS.reserve::<ObjectEventRecord>(0)")
            .count(),
        1
    );
    assert!(
        !object_ordinary.contains("EVENTS.reserve::<Record>(0)"),
        "ordinary copy reserves the concrete record"
    );
    assert_eq!(object.matches("EVENTS.reserve::<Record>(0)").count(), 1);
    assert!(
        !object_ordinary.contains("Record::payload("),
        "ordinary copy addresses the concrete payload directly"
    );
    assert_eq!(object.matches("Record::payload(").count(), 2);
    // Documented difference 3: capture specialization. The ordinary
    // copy captures with the false specialization; the generic copy
    // threads its JOURNAL parameter.
    assert_eq!(
        object_ordinary
            .matches("capture_return_facts::<false>")
            .count(),
        1
    );
    assert!(
        !object_ordinary.contains("capture_return_facts::<JOURNAL>"),
        "ordinary copy captures without the journal parameter"
    );
    assert_eq!(object.matches("capture_return_facts::<JOURNAL>").count(), 1);
    // Documented difference 4: accounting/facts lifetime. The generic
    // copy ends the aggregate lifetime in a block before the deep
    // attribute readers (the journal stack optimisation); the ordinary
    // copy keeps the linear green shape.
    assert!(
        object.contains("let (mut entry, rv, mechanism, capture_flags) = {"),
        "generic copy keeps the lifetime-ending block"
    );
    assert!(
        !object_ordinary.contains("let (mut entry, rv, mechanism, capture_flags) = {"),
        "ordinary copy keeps the linear shape"
    );
    assert!(
        object_ordinary.contains("let facts = unsafe { capture_return_facts::<false>"),
        "ordinary copy captures facts linearly"
    );
    // Documented difference 5: journal program calls. Only the generic
    // copy routes, gaps and completes through the journal program.
    for call in [
        "journal_roots::program::route(",
        "journal_roots::program::gap()",
        "journal_roots::program::complete(",
    ] {
        assert!(
            object.contains(call),
            "generic copy must keep its {call} journal call"
        );
        assert!(
            !object_ordinary.contains(call),
            "ordinary copy must not call {call}"
        );
    }
    assert!(
        !object_ordinary.contains("journal_roots"),
        "ordinary copy must not name the journal program"
    );
    // Documented difference 6: ring-loss gap guard. The ordinary copy
    // gaps on the plain settled guard; the generic copy conjoins the
    // journal parameter. The journal gap test pins each guard's exact
    // block and rejects the flipped-guard mutant per copy.
    assert!(
        object_ordinary.contains("if !failed {"),
        "ordinary copy gaps on the plain settled guard"
    );
    assert!(
        !object_ordinary.contains("JOURNAL ||"),
        "ordinary copy guard names no journal parameter"
    );
    assert!(
        object.contains("if !failed && (JOURNAL || cfg!(p11scope_birth_marker)) {"),
        "generic copy gaps on the journal-conjoined guard"
    );
}

#[test]
fn object_producer_cleanup_result_reaches_exec_exit_fault() {
    owner_fixture::run_object_subcommand(
        "object_producer_cleanup_result_reaches_exec_exit_fault",
        "object custody cleanup result passed",
    );
    let directory = tempfile::tempdir().expect("temporary object custody lifecycle check");
    let object = embedded_object(directory.path());
    let report = run_object_checker(&object, "exec-exit-fault");
    println!("{report}");
    // Only cleanup outcome 1 is failure: 0 is a healthy settle with no live
    // START, 2 is a healthy settle that abandoned at least one live START.
    // Both roots fault only on 1, before lifecycle bookkeeping, and never
    // return early. The exit root dirties the leader marker row on 2; the
    // exec root leaves 2 silently healthy (the new image is a fresh prefix).
    let source =
        std::fs::read_to_string("crates/ebpf/src/main.rs").expect("read BPF lifecycle roots");
    {
        let root = "fn sched_process_exec_impl(_ctx: RawTracePointContext) -> u32 {";
        let body = source_between(&source, root, "pub fn sched_process_exit");
        let guard = "if unsafe { p11_owner_cleanup() } == 1 {";
        let opened = body
            .find(guard)
            .unwrap_or_else(|| panic!("{root} must fault only on cleanup == 1"));
        let arm = &body[opened..];
        let closed = arm.find("\n    }\n").expect("guarded fault arm closes");
        let arm = &arm[..closed];
        assert!(
            arm.contains("p11_object_fault()"),
            "{root} must fault on cleanup failure"
        );
        assert!(
            !arm.contains("return"),
            "{root} must continue lifecycle bookkeeping after the fault"
        );
        let fault_at = opened + arm.find("p11_object_fault()").expect("fault site");
        for marker in ["p11_instance_exec()", "scope_auth()"] {
            let site = body
                .find(marker)
                .unwrap_or_else(|| panic!("{root} must still contain {marker}"));
            assert!(fault_at < site, "{root} must fault before {marker}");
        }
        assert!(
            body.contains("Only 1 is"),
            "{root} must document that only 1 is failure"
        );
        assert!(
            !body.contains("OWNER_CLEANUP_ABANDONED_START"),
            "{root} must not gap on 2 (fresh prefix leaves it healthy)"
        );
        assert!(
            !body.contains("p11_instance_scope_gap()"),
            "{root} must not gap on cleanup"
        );
    }
    {
        let root = "fn sched_process_exit_impl(_ctx: RawTracePointContext) -> u32 {";
        let body = source_between(&source, root, "fn cookie_of<C>");
        let read = "let cleanup = unsafe { p11_owner_cleanup() };";
        let read_at = body
            .find(read)
            .unwrap_or_else(|| panic!("{root} must read the cleanup outcome once"));
        let fault_guard = "if cleanup == 1 {";
        let fault_opened = body
            .find(fault_guard)
            .unwrap_or_else(|| panic!("{root} must fault only on cleanup == 1"));
        assert!(
            read_at < fault_opened,
            "{root} must read the cleanup result before the fault arm"
        );
        let arm = &body[fault_opened..];
        let closed = arm.find("\n    }\n").expect("guarded fault arm closes");
        let arm = &arm[..closed];
        assert!(
            arm.contains("p11_object_fault()"),
            "{root} must fault on cleanup failure"
        );
        assert!(
            !arm.contains("return"),
            "{root} must continue lifecycle bookkeeping after the fault"
        );
        let gap_guard = "if cleanup == OWNER_CLEANUP_ABANDONED_START {";
        let gap_opened = body
            .find(gap_guard)
            .unwrap_or_else(|| panic!("{root} must handle the abandoned-START outcome explicitly"));
        assert!(
            read_at < gap_opened,
            "{root} must read the cleanup result before the gap arm"
        );
        let gap_arm = &body[gap_opened..];
        let gap_closed = gap_arm
            .find("\n    }\n")
            .expect("abandoned-START gap arm closes");
        let gap_arm = &gap_arm[..gap_closed];
        assert!(
            gap_arm.contains("p11_instance_scope_gap()"),
            "{root} must dirty the leader row on the abandoned-START outcome"
        );
        assert!(
            !gap_arm.contains("p11_object_fault()"),
            "{root} must not fault on the healthy abandoned-START outcome"
        );
        let fault_at = fault_opened + arm.find("p11_object_fault()").expect("fault site");
        let gap_at = gap_opened + gap_arm.find("p11_instance_scope_gap()").expect("gap site");
        for marker in ["p11_root_current_exit()", "pid_tgid as u32 !="] {
            let site = body
                .find(marker)
                .unwrap_or_else(|| panic!("{root} must still contain {marker}"));
            assert!(
                fault_at < site && gap_at < site,
                "{root} must settle cleanup before {marker}"
            );
        }
        // Only comments may sit between the read, fault, gap and inventory
        // arms: any inserted statement (an early return, a shadowed outcome,
        // a hoisted filter) would reorder lifecycle teardown unseen.
        let contiguous = |text: &str| -> Option<()> {
            let read_block = "#[cfg(not(feature = \"inventory-only\"))]\n    let cleanup = unsafe { p11_owner_cleanup() };";
            let read_at = text.find(read_block)?;
            let read_end = read_at + read_block.len();
            let fault_open = "#[cfg(not(feature = \"inventory-only\"))]\n    if cleanup == 1 {";
            let fault_at = read_end + text[read_end..].find(fault_open)?;
            let fault_end = fault_at + text[fault_at..].find("\n    }\n")? + "\n    }".len();
            let gap_open = "#[cfg(p11scope_birth_marker)]\n    #[cfg(not(any(feature = \"inventory-only\", feature = \"counter-broad\")))]\n    if cleanup == OWNER_CLEANUP_ABANDONED_START {";
            let gap_at = fault_end + text[fault_end..].find(gap_open)?;
            let gap_end = gap_at + text[gap_at..].find("\n    }\n")? + "\n    }".len();
            let inventory_block =
                "#[cfg(feature = \"inventory-only\")]\n    let _ = unsafe { p11_owner_cleanup() };";
            let inventory_at = gap_end + text[gap_end..].find(inventory_block)?;
            for region in [
                &text[read_end..fault_at],
                &text[fault_end..gap_at],
                &text[gap_end..inventory_at],
            ] {
                let stripped: Vec<&str> = region
                    .lines()
                    .map(|line| match line.find("//") {
                        Some(at) => &line[..at],
                        None => line,
                    })
                    .collect();
                if !stripped.join("\n").trim().is_empty() {
                    return None;
                }
            }
            Some(())
        };
        assert!(
            contiguous(body).is_some(),
            "{root} exit prologue arms must be contiguous (comments only between them)"
        );
        // Mutant control: an early return slipped between the gap arm and
        // the inventory arm keeps every pin above (guards, sites, order),
        // so only the contiguity rule above catches it.
        let holed = body.replacen(
            "#[cfg(feature = \"inventory-only\")]",
            "    return 0;\n    #[cfg(feature = \"inventory-only\")]",
            1,
        );
        assert_ne!(holed, body, "early-return mutant must change the exit body");
        assert!(
            holed.contains(fault_guard) && holed.contains(gap_guard),
            "early-return mutant must keep the fault and gap guards"
        );
        let holed_gap = holed
            .find("p11_instance_scope_gap()")
            .expect("mutant keeps the gap site");
        let holed_root = holed
            .find("p11_root_current_exit()")
            .expect("mutant keeps the root exit");
        assert!(
            holed_gap < holed_root,
            "early-return mutant must keep the settle-before-exit order"
        );
        assert!(
            contiguous(&holed).is_none(),
            "early-return mutant must be caught by the contiguity rule"
        );
        for replacement in ["", "#[cfg(any())]"] {
            let altered = body.replacen("#[cfg(p11scope_birth_marker)]", replacement, 1);
            assert_ne!(altered, body, "marker selector mutant must change the body");
            assert!(
                contiguous(&altered).is_none(),
                "the exact marker selector must remain part of the contiguous gap arm"
            );
        }
    }
}

/// Idle cleanup with no live START settles exactly zero: the healthy twin
/// of the abandoned-START outcome, including discovery-only abandonment.
#[test]
fn object_producer_cleanup_idle_returns_zero() {
    owner_fixture::run_object_subcommand(
        "object_producer_cleanup_idle_returns_zero",
        "object custody idle cleanup passed",
    );
}

/// G06/E2: side-insert success followed by a readback miss never
/// authorizes ready storage: explicit failure, no publication, no orphan
/// row, exactly settled lease, visible bookkeeping, foreign rows
/// untouched, fail-closed successors and converging repeated cleanup.
#[test]
fn object_owner_readback_failure_never_authorizes() {
    owner_fixture::run_object_subcommand(
        "object_producer_alloc_readback_failure_preserves_cleanup_authority",
        "object custody alloc readback passed",
    );
}

/// G06/E2 fix round 1: a failed orphan sweep keeps START, its count
/// and its lease instead of stranding a permanent zeroed row: explicit
/// failure, no authorization, eventual teardown cleanup, converging
/// repeats and an untouched sibling lease.
#[test]
fn object_owner_orphan_delete_failure_keeps_retry_route() {
    owner_fixture::run_object_subcommand(
        "object_producer_orphan_delete_failure_keeps_cleanup_authority",
        "object custody orphan delete failure passed",
    );
}

/// G06/E2: empty-lease refund failure stays visible: rows retire, the
/// failure is never lost or double-refunded, repeats stay failed, and
/// the sibling lease keeps its row, record and unit. Reconciles the
/// historical empty-lease shorthand (no defect reproduced; pinned).
#[test]
fn object_owner_empty_refund_failure_faults() {
    owner_fixture::run_object_subcommand(
        "object_producer_empty_lease_refund_failure_remains_visible",
        "object custody empty refund passed",
    );
}

/// G06/E2: a sweep-adjacent side lookup miss preserves custody: the
/// hidden orphan is kept intact (never deleted blindly) and later live
/// work sweeps it exactly once with exact accounting and proven scrub.
#[test]
fn object_owner_sweep_adjacent_lookup_preserves_custody() {
    owner_fixture::run_object_subcommand(
        "object_owner_sweep_adjacent_lookup_preserves_custody",
        "object custody sweep adjacent passed",
    );
}

/// Independent birth-marker expectation from the switch requests and
/// the build inputs, never from the build's own output: the marker
/// follows the journal decision, and the journal ships in FULL, wide
/// and P0 builds (never SMALL, unsafe, proof or counter-artifact
/// configurations).
fn frames_expected_marker_enabled() -> bool {
    fn small_requested() -> bool {
        option_env!("P11SCOPE_SMALL_RING").is_some_and(|value| value == "1" || value == "true")
            || option_env!("P11SCOPE_SMALL_STATE_MAPS")
                .is_some_and(|value| value == "1" || value == "true")
            || option_env!("P11SCOPE_SMALL_DISCOVERY_RING")
                .is_some_and(|value| value == "1" || value == "true")
    }
    let journal_selected = match option_env!("P11SCOPE_JOURNAL") {
        None => {
            !cfg!(feature = "unsafe-unvalidated-metadata")
                && !small_requested()
                && option_env!("P11SCOPE_JOURNAL_PROOF") != Some("1")
                && option_env!("P11SCOPE_IMAGE_BANK_PROOF") != Some("1")
                && option_env!("P11SCOPE_COUNTER_ARTIFACTS") != Some("1")
        }
        Some("1") => true,
        Some("0") => false,
        Some(other) => panic!("malformed P11SCOPE_JOURNAL request {other:?}"),
    };
    match option_env!("P11SCOPE_BIRTH_MARKER") {
        None => journal_selected,
        Some("1") => true,
        Some("0") => false,
        Some(other) => panic!("malformed P11SCOPE_BIRTH_MARKER request {other:?}"),
    }
}

#[test]
fn object_producer_compiled_journal_frames_are_bounded() {
    // Journal-object frame bound (v0.8.0 keymeta Task 2, spec §8.5):
    // the same unmodified 512-byte chain limit covers the base pair
    // plus the length pair. P0 journal builds carry the base pair
    // only; builds that omit the journal object assert the omission.
    if p11scope::EBPF_JOURNAL_OBJECT.is_empty() {
        assert_ne!(
            env!("P11SCOPE_JOURNAL_ENABLED"),
            "1",
            "a journal-enabled build must embed the journal object"
        );
        return;
    }
    let directory = tempfile::tempdir().expect("temporary journal frame check");
    let object = directory.path().join("p11scope-ebpf-journal");
    std::fs::write(&object, p11scope::EBPF_JOURNAL_OBJECT).expect("write actual journal object");
    let mode = if cfg!(feature = "stub-object-attributes") {
        "journal-frames-p0"
    } else {
        "journal-frames"
    };
    let report = run_object_checker(&object, mode);
    println!("{report}");
}

#[test]
fn object_producer_compiled_frames_are_bounded() {
    let directory = tempfile::tempdir().expect("temporary object custody frame check");
    let object = embedded_object(directory.path());
    // Printed, not just carried in the assert message: with --nocapture this
    // is the map-allocation and frame/instruction measurement record.
    // The checker validates the object against the frozen inventory for
    // its exact profile: capacity (wide or default) crossed with
    // metadata (diagnostic or plain), and the marker set where the
    // build carries it.
    let marker = frames_expected_marker_enabled();
    let mode = match (
        cfg!(feature = "wide-detailed-2112"),
        cfg!(feature = "unsafe-unvalidated-metadata"),
        marker,
    ) {
        (true, true, _) => "frames-wide-diagnostic",
        (true, false, true) => "frames-wide-marker",
        (true, false, false) => "frames-wide",
        (false, true, _) => "frames-diagnostic",
        (false, false, _) => "frames",
    };
    let report = run_object_checker(&object, mode);
    println!("{report}");
}

#[test]
fn object_producer_compiled_function_abis_fit_five_registers() {
    let directory = tempfile::tempdir().expect("temporary actual BPF ABI check");
    let object = embedded_object(directory.path());
    println!("{}", run_object_checker(&object, "function-abis"));
}

#[test]
fn object_producer_scalar_globals_are_exact_and_reachable() {
    let directory = tempfile::tempdir().expect("temporary scalar object capture check");
    let object = embedded_object(directory.path());
    let mode = if cfg!(feature = "stub-object-attributes") {
        "scalar-globals-p0"
    } else {
        "scalar-globals"
    };
    println!("{}", run_object_checker(&object, mode));
}

#[test]
fn object_producer_sweep_path_within_jump_budget() {
    // Both teardown sweeps run every slot per cleanup through bpf_loop
    // callbacks; each per-slot branch still costs the callback's verified
    // paths and the runtime of every slot. The callbacks stay branch-lean
    // by construction, with no per-iteration carried accumulators: those
    // multiply verifier states (live 17k-state blowup). Bulk helpers and
    // the outlined sweep worker stay out for the same reason.
    let native =
        std::fs::read_to_string("crates/ebpf/native/task_owner.c").expect("read native owner");
    for forbidden in [
        "object_sweep_orphan_slot",
        "count_add",
        "u64 retired",
        "u64 swept",
    ] {
        assert!(
            !native.contains(forbidden),
            "sweep path must not carry {forbidden}"
        );
    }
    let sweep = source_between(
        &native,
        "static long owner_cleanup_start_callback(",
        "static long owner_cleanup_orphan_callback(",
    );
    assert!(
        !sweep.contains("int retired = "),
        "START sweep must test retirement directly, not materialize it"
    );
    let orphans = source_between(
        &native,
        "static long owner_cleanup_orphan_callback(",
        "#endif",
    );
    assert!(
        orphans.contains("count(&context->ctl->abandoned_start);"),
        "orphan sweep must count per retired row"
    );
    assert!(
        !native.contains("return side ? -1 : 0;"),
        "remove tail must settle branchlessly"
    );
    assert!(
        native.contains("marker - 2 > OBJECT_DESCRIPTORS_COUNT - 2"),
        "marker range must fuse into one unsigned comparison"
    );
    assert!(
        native.contains("^ start_u64(start_value, OBJECT_CALL_START_IMAGE_OFF)"),
        "binding check must combine by xor"
    );
}

#[test]
fn object_kem_owned_pointer_and_guard_clearing_matrix() {
    owner_fixture::run_object_subcommand(
        "object_kem_owned_pointer_and_guard_clearing_matrix",
        "object custody KEM clearing matrix passed",
    );
}

// ENTRY-to-emission through the real native transaction: actual native
// START/side allocation, the actual shared KEM entry adapter on that
// owned row, the real required=1 side query, the shared return fill,
// the real tail emission boundary, and the real native retire. No
// hand-built row, no substitute predicate, no quiet drain: the bridge
// exposes native setup plus read-only inspection only, so phase is
// asserted, never repaired, between the production adapters. Covers
// healthy calls, finite no-read refusals, and loud-failure cleanup.
#[test]
fn object_kem_native_entry_to_emission_connected() {
    use p11scope_ebpf_common::LinuxLayout;
    use p11scope_ebpf_common::object_capture::handle_status as hst;
    use p11scope_ebpf_common::object_flow::{
        adapter_fill_return, adapter_kem_entry, adapter_tail_fill,
    };
    use p11scope_ebpf_common::object_wire::{ObjectCallWire, ObjectStart, canonical_object_wire};
    use std::ffi::{CString, c_int, c_long, c_void};
    use std::mem::{offset_of, size_of};

    // Native key/seed layouts (task_owner.h static asserts pin the C
    // side; the bridge-reported sizes pin the match at runtime).
    #[repr(C)]
    struct OwnerStartKey {
        pid_tgid: u64,
        slot: u32,
        pad: u32,
    }
    #[repr(C)]
    struct CallStartSeed {
        ts_ns: u64,
        task_cookie: u64,
        exec_id: u64,
        object_required: u64,
    }
    assert_eq!(size_of::<OwnerStartKey>(), 16);
    assert_eq!(size_of::<CallStartSeed>(), 32);
    assert_eq!(size_of::<ObjectStart>(), 432);
    assert_eq!(offset_of!(ObjectStart, phase), 31);

    unsafe fn lookup(handle: *mut c_void, name: &str) -> *mut c_void {
        let symbol = CString::new(name).unwrap();
        let found = unsafe { libc::dlsym(handle, symbol.as_ptr()) };
        assert!(!found.is_null(), "bridge dlsym {name}");
        found
    }

    #[derive(Clone, Copy)]
    struct Leg {
        encapsulate: bool,
        layout: LinuxLayout,
        template: Option<u64>,
        count: Option<u64>,
        arg6: Option<u64>,
        stack_cell: Result<u64, ()>,
        stack_pointer: u64,
        kem_wired: bool,
        output_non_null: bool,
        loud: bool,
        row_function: u32,
        retained: u64,
        return_reads: u32,
        return_status: u8,
    }
    // Healthy FULL calls, finite no-read refusals (P0, query shape,
    // template/length overlap, unreadable cell, invalid span), and
    // loud failures (wrapping arg-7 address, row/descriptor
    // mismatch) that keep ENTRY for the caller's loud cleanup.
    const LEGS: [Leg; 12] = [
        Leg {
            encapsulate: true,
            layout: LinuxLayout::Lp64,
            template: Some(0x5000),
            count: Some(2),
            arg6: Some(0x6000),
            stack_cell: Ok(0x7000),
            stack_pointer: 0x1000,
            kem_wired: true,
            output_non_null: true,
            loud: false,
            row_function: 92,
            retained: 0x7000,
            return_reads: 1,
            return_status: hst::VALUE,
        },
        Leg {
            encapsulate: true,
            layout: LinuxLayout::Ilp32,
            template: Some(0x5000),
            count: Some(2),
            arg6: Some(0x6000),
            stack_cell: Ok(0x7000),
            stack_pointer: 0x1000,
            kem_wired: true,
            output_non_null: true,
            loud: false,
            row_function: 92,
            retained: 0x7000,
            return_reads: 1,
            return_status: hst::VALUE,
        },
        Leg {
            encapsulate: false,
            layout: LinuxLayout::Lp64,
            template: Some(0x5000),
            count: Some(2),
            arg6: Some(9),
            stack_cell: Ok(0x7000),
            stack_pointer: 0x1000,
            kem_wired: true,
            output_non_null: true,
            loud: false,
            row_function: 93,
            retained: 0x7000,
            return_reads: 1,
            return_status: hst::VALUE,
        },
        Leg {
            encapsulate: false,
            layout: LinuxLayout::Ilp32,
            template: Some(0x5000),
            count: Some(2),
            arg6: Some(9),
            stack_cell: Ok(0x7000),
            stack_pointer: 0x1000,
            kem_wired: true,
            output_non_null: true,
            loud: false,
            row_function: 93,
            retained: 0x7000,
            return_reads: 1,
            return_status: hst::VALUE,
        },
        Leg {
            encapsulate: true,
            layout: LinuxLayout::Lp64,
            template: Some(0x5000),
            count: Some(2),
            arg6: Some(0x6000),
            stack_cell: Ok(0x7000),
            stack_pointer: 0x1000,
            kem_wired: false,
            output_non_null: true,
            loud: false,
            row_function: 92,
            retained: 0,
            return_reads: 0,
            return_status: hst::UNREADABLE,
        },
        Leg {
            encapsulate: true,
            layout: LinuxLayout::Lp64,
            template: Some(0x5000),
            count: Some(2),
            arg6: Some(0x6000),
            stack_cell: Ok(0x7000),
            stack_pointer: 0x1000,
            kem_wired: true,
            output_non_null: false,
            loud: false,
            row_function: 92,
            retained: 0,
            return_reads: 0,
            return_status: hst::UNREADABLE,
        },
        Leg {
            encapsulate: true,
            layout: LinuxLayout::Lp64,
            template: Some(0x6FF0),
            count: Some(2),
            arg6: Some(0x6000),
            stack_cell: Ok(0x7000),
            stack_pointer: 0x1000,
            kem_wired: true,
            output_non_null: true,
            loud: false,
            row_function: 92,
            retained: 0,
            return_reads: 0,
            return_status: hst::UNREADABLE,
        },
        Leg {
            encapsulate: true,
            layout: LinuxLayout::Lp64,
            template: Some(0x5000),
            count: Some(2),
            arg6: Some(0x7004),
            stack_cell: Ok(0x7000),
            stack_pointer: 0x1000,
            kem_wired: true,
            output_non_null: true,
            loud: false,
            row_function: 92,
            retained: 0,
            return_reads: 0,
            return_status: hst::UNREADABLE,
        },
        Leg {
            encapsulate: false,
            layout: LinuxLayout::Lp64,
            template: Some(0x5000),
            count: Some(2),
            arg6: Some(9),
            stack_cell: Err(()),
            stack_pointer: 0x1000,
            kem_wired: true,
            output_non_null: true,
            loud: false,
            row_function: 93,
            retained: 0,
            return_reads: 0,
            return_status: hst::UNREADABLE,
        },
        Leg {
            encapsulate: true,
            layout: LinuxLayout::Lp64,
            template: Some(0x5000),
            count: Some(2),
            arg6: Some(0x6000),
            stack_cell: Ok(u64::MAX),
            stack_pointer: 0x1000,
            kem_wired: true,
            output_non_null: true,
            loud: false,
            row_function: 92,
            retained: u64::MAX,
            return_reads: 0,
            return_status: hst::INVALID_SPAN,
        },
        Leg {
            encapsulate: true,
            layout: LinuxLayout::Lp64,
            template: Some(0x5000),
            count: Some(2),
            arg6: Some(0x6000),
            stack_cell: Ok(0x7000),
            stack_pointer: u64::MAX - 15,
            kem_wired: true,
            output_non_null: true,
            // The wrapping stack address is SysV-only: on aarch64 the
            // result arrives in x7 and no stack cell is addressed, so
            // this leg is the healthy retention there.
            loud: !cfg!(target_arch = "aarch64"),
            row_function: 92,
            retained: if cfg!(target_arch = "aarch64") {
                0x7000
            } else {
                0
            },
            return_reads: if cfg!(target_arch = "aarch64") { 1 } else { 0 },
            return_status: if cfg!(target_arch = "aarch64") {
                hst::VALUE
            } else {
                hst::UNREADABLE
            },
        },
        Leg {
            encapsulate: true,
            layout: LinuxLayout::Lp64,
            template: Some(0x5000),
            count: Some(2),
            arg6: Some(0x6000),
            stack_cell: Ok(0x7000),
            stack_pointer: 0x1000,
            kem_wired: true,
            output_non_null: true,
            loud: true,
            row_function: 93,
            retained: 0,
            return_reads: 0,
            return_status: hst::UNREADABLE,
        },
    ];

    for small in [false, true] {
        let directory = tempfile::tempdir().expect("native KEM bridge directory");
        let library = owner_fixture::compile_owner_bridge(directory.path(), "kem-bridge.so", small);
        let path = CString::new(library.to_str().unwrap()).unwrap();
        let handle = unsafe { libc::dlopen(path.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
        assert!(!handle.is_null(), "dlopen {}", library.display());
        // SAFETY: signatures match task_owner.h and the bridge exports.
        let bridge_reset: unsafe extern "C" fn() =
            unsafe { std::mem::transmute(lookup(handle, "p11scope_kem_bridge_reset")) };
        let bridge_pid: unsafe extern "C" fn() -> u64 =
            unsafe { std::mem::transmute(lookup(handle, "p11scope_kem_bridge_pid")) };
        let bridge_phase: unsafe extern "C" fn(*const c_void) -> u32 =
            unsafe { std::mem::transmute(lookup(handle, "p11scope_kem_bridge_phase")) };
        let bridge_outstanding: unsafe extern "C" fn() -> u64 =
            unsafe { std::mem::transmute(lookup(handle, "p11scope_kem_bridge_outstanding")) };
        let bridge_poison: unsafe extern "C" fn() -> u64 =
            unsafe { std::mem::transmute(lookup(handle, "p11scope_kem_bridge_poison")) };
        let bridge_start_present: unsafe extern "C" fn(*const OwnerStartKey) -> c_int =
            unsafe { std::mem::transmute(lookup(handle, "p11scope_kem_bridge_start_present")) };
        let bridge_side_present: unsafe extern "C" fn(*const OwnerStartKey) -> c_int =
            unsafe { std::mem::transmute(lookup(handle, "p11scope_kem_bridge_side_present")) };
        let bridge_idle: unsafe extern "C" fn() -> c_int =
            unsafe { std::mem::transmute(lookup(handle, "p11scope_kem_bridge_idle")) };
        let bridge_object_start_size: unsafe extern "C" fn() -> u64 =
            unsafe { std::mem::transmute(lookup(handle, "p11scope_kem_bridge_object_start_size")) };
        let bridge_phase_offset: unsafe extern "C" fn() -> u64 =
            unsafe { std::mem::transmute(lookup(handle, "p11scope_kem_bridge_phase_offset")) };
        let bridge_key_size: unsafe extern "C" fn() -> u64 =
            unsafe { std::mem::transmute(lookup(handle, "p11scope_kem_bridge_key_size")) };
        let bridge_seed_size: unsafe extern "C" fn() -> u64 =
            unsafe { std::mem::transmute(lookup(handle, "p11scope_kem_bridge_seed_size")) };
        let owner_start_begin: unsafe extern "C" fn(
            *const OwnerStartKey,
            *const CallStartSeed,
        ) -> *mut c_void = unsafe { std::mem::transmute(lookup(handle, "p11_owner_start_begin")) };
        let object_side_get: unsafe extern "C" fn(*const OwnerStartKey, u32, u32) -> *mut c_void =
            unsafe { std::mem::transmute(lookup(handle, "p11_object_side_get")) };
        let owner_start_remove: unsafe extern "C" fn(*const OwnerStartKey, u32) -> c_long =
            unsafe { std::mem::transmute(lookup(handle, "p11_owner_start_remove")) };
        // The shared row/key/seed layouts match on both sides of the
        // bridge before any owned row is touched.
        assert_eq!(unsafe { bridge_object_start_size() }, 432);
        assert_eq!(unsafe { bridge_phase_offset() }, 31);
        assert_eq!(unsafe { bridge_key_size() }, 16);
        assert_eq!(unsafe { bridge_seed_size() }, 32);

        for (variant, leg) in LEGS.iter().enumerate() {
            let tag = format!("small={small} variant={variant}");
            let descriptor = if leg.encapsulate { 93u32 } else { 94u32 };
            let action = if leg.encapsulate { 13u8 } else { 14u8 };
            let row = canonical_object_wire(leg.row_function);
            unsafe { bridge_reset() };
            let key = OwnerStartKey {
                pid_tgid: unsafe { bridge_pid() },
                slot: 7,
                pad: 0,
            };
            let seed = CallStartSeed {
                ts_ns: 0x1357_9BDF_0246_8ACE,
                task_cookie: 0x1234_5678_9ABC_DEF0,
                exec_id: 0x2468_ACE0_1357_9BDF,
                object_required: u64::from(descriptor + 1),
            };
            // Real native START plus subordinate side allocation.
            let start = unsafe { owner_start_begin(&key, &seed) };
            assert!(!start.is_null(), "{tag}: native START alloc");
            let side = unsafe { object_side_get(&key, descriptor, 0) };
            assert!(!side.is_null(), "{tag}: native side row");
            assert_eq!(side as usize % 8, 0, "{tag}: row alignment");
            assert_eq!(unsafe { bridge_phase(side) }, 1, "{tag}: ENTRY phase");
            // The real required gate refuses ENTRY before the adapter runs.
            assert!(
                unsafe { object_side_get(&key, descriptor, 1) }.is_null(),
                "{tag}: required refuses ENTRY"
            );
            // Native binding intact before the adapter touches the row.
            let probe = unsafe { &*(side as *const ObjectStart) };
            assert_eq!(probe.descriptor_index, descriptor, "{tag}: binding index");
            assert_eq!(probe.action, action, "{tag}: binding action");
            assert_eq!(
                probe.image.task_cookie, seed.task_cookie,
                "{tag}: image cookie"
            );
            assert_eq!(probe.image.exec_id, seed.exec_id, "{tag}: image exec");
            assert_eq!(probe.entry_ns, seed.ts_ns, "{tag}: entry time");
            assert_eq!(probe.result_ptrs, [0, 0], "{tag}: no result yet");

            let table: [(u8, Option<u64>); 7] = [
                (2, Some(0x1111)),
                (3, leg.template),
                (4, leg.count),
                (5, Some(0x8000)),
                (6, leg.arg6),
                (7, None),
                (0, None),
            ];
            let mut entry_reads = Vec::new();
            // The production callers pass the x7 register value on
            // aarch64 and None on SysV (stack cell read through the
            // reader below); model both from the one scripted cell.
            let arg7_register = if cfg!(target_arch = "aarch64") {
                leg.stack_cell.ok()
            } else {
                None
            };
            let entry_ok = adapter_kem_entry(
                unsafe { Some(&mut *(side as *mut ObjectStart)) },
                descriptor,
                Some(&row),
                leg.layout,
                leg.stack_pointer,
                arg7_register,
                leg.kem_wired,
                leg.output_non_null,
                false,
                &mut |index| {
                    table
                        .iter()
                        .find_map(|slot| (slot.0 == index).then_some(slot.1).flatten())
                },
                p11scope_ebpf_common::FnReader(|address, _layout| {
                    entry_reads.push(address);
                    leg.stack_cell
                }),
            );
            if leg.loud {
                assert!(!entry_ok, "{tag}: loud entry refuses");
                assert!(entry_reads.is_empty(), "{tag}: loud entry reads nothing");
                // ENTRY kept for the caller's loud cleanup; the
                // required gate still refuses.
                assert_eq!(unsafe { bridge_phase(side) }, 1, "{tag}: ENTRY kept");
                assert!(
                    unsafe { object_side_get(&key, descriptor, 1) }.is_null(),
                    "{tag}: required still refuses"
                );
            } else {
                assert!(entry_ok, "{tag}: entry acquires");
                // Query shapes keep the input only and return before
                // the arg-7 read; P0 refuses before any acquisition.
                let query_only = leg.encapsulate && !leg.output_non_null;
                if leg.kem_wired && !query_only {
                    let arg7 = if leg.layout == LinuxLayout::Lp64 {
                        0x1010
                    } else {
                        0x1020
                    };
                    assert_eq!(
                        entry_reads,
                        if cfg!(target_arch = "aarch64") {
                            Vec::new()
                        } else {
                            vec![arg7]
                        },
                        "{tag}: exactly the retention read (stack cell on SysV, register on aarch64)"
                    );
                } else {
                    assert!(entry_reads.is_empty(), "{tag}: entry reads nothing");
                }
                // The real shared adapter advanced ENTRY to READY; the
                // harness only asserts phase, never writes it.
                assert_eq!(unsafe { bridge_phase(side) }, 2, "{tag}: READY phase");
                let required = unsafe { object_side_get(&key, descriptor, 1) };
                assert!(
                    !required.is_null() && required == side,
                    "{tag}: required admits READY"
                );
                let probe = unsafe { &*(side as *const ObjectStart) };
                assert_eq!(
                    probe.result_ptrs,
                    [leg.retained, 0],
                    "{tag}: retained result"
                );
                let mut fill_reads = 0u32;
                let fill_ok = adapter_fill_return(
                    unsafe { Some(&mut *(side as *mut ObjectStart)) },
                    descriptor,
                    Some(&row),
                    0,
                    leg.layout,
                    0,
                    0,
                    true,
                    p11scope_ebpf_common::FnReader(|address, _layout| {
                        fill_reads += 1;
                        assert_eq!(address, 0x7000, "{tag}: fill reads the cell");
                        Ok(0x777)
                    }),
                );
                assert!(fill_ok, "{tag}: return fill");
                assert_eq!(fill_reads, leg.return_reads, "{tag}: return reads");
                assert_eq!(unsafe { bridge_phase(side) }, 3, "{tag}: RETURNING phase");
                let probe = unsafe { &*(side as *const ObjectStart) };
                assert_eq!(
                    probe.result_statuses,
                    [leg.return_status, hst::ABSENT],
                    "{tag}: result status"
                );
                // Real tail emission boundary on the RETURNING row.
                let mut tail = ObjectCallWire::default();
                let tail_ok = unsafe {
                    adapter_tail_fill(
                        &mut tail,
                        Some(&*(side as *const ObjectStart)),
                        descriptor,
                        Some(&row),
                    )
                };
                assert!(tail_ok, "{tag}: tail emission");
                assert_eq!(tail.version, 1, "{tag}: tail version");
                assert_eq!(tail.bytes, 240, "{tag}: tail bytes");
                assert_eq!(tail.descriptor_index, descriptor, "{tag}: tail index");
                assert_eq!(tail.action, row.action, "{tag}: tail action");
                assert_eq!(tail.input_handles, probe.inputs, "{tag}: tail inputs");
                assert_eq!(
                    tail.input_status, probe.input_statuses,
                    "{tag}: tail input status"
                );
                assert_eq!(
                    tail.result_handles, probe.result_ptrs,
                    "{tag}: tail results"
                );
                assert_eq!(
                    tail.result_status, probe.result_statuses,
                    "{tag}: tail result status"
                );
            }
            // Real native retire: re-validates, scrubs, deletes.
            let removed = unsafe { owner_start_remove(&key, 1) };
            assert_eq!(removed, 0, "{tag}: native retire");
            assert_eq!(
                unsafe { bridge_start_present(&key) },
                0,
                "{tag}: START gone"
            );
            assert_eq!(unsafe { bridge_side_present(&key) }, 0, "{tag}: side gone");
            assert_eq!(unsafe { bridge_outstanding() }, 0, "{tag}: lease refunded");
            assert_eq!(unsafe { bridge_poison() }, 0, "{tag}: no poison");
            assert_eq!(unsafe { bridge_idle() }, 1, "{tag}: owner idle");
        }
        println!("native KEM ENTRY-to-emission connected: 12 legs on small={small}");
    }
}

#[test]
fn object_producer_scrub_preserves_whole_side_and_neighbors() {
    owner_fixture::run_object_subcommand(
        "object_producer_scrub_preserves_whole_side_and_neighbors",
        "object custody complete scrub passed",
    );
    let directory = tempfile::tempdir().expect("complete emitted side scrub");
    let object = embedded_object(directory.path());
    let mode = if cfg!(feature = "wide-detailed-2112") {
        "scrubs-wide"
    } else {
        "scrubs"
    };
    println!("{}", run_object_checker(&object, mode));
}

/// Actual emitted-object custody checks: exact owned-map allocation,
/// bounded leaf frames with no nested calls, bounded root call chains, and
/// fault-call placement. Modes: `frames`, `return-fault`, `exec-exit-fault`.
const OBJECT_CHECKER: &str = r##"
from pathlib import Path
import struct
import sys

sys.path.insert(0, str(Path('scripts').resolve()))
from _loader import load_path

checker = load_path(Path('scripts/check-bpf-map-defs.py'), 'object_custody_checker')

LEAF_FRAME_BOUND = 64
ROOT_CHAIN_BOUND = 512


def bodies_and_relocations(data):
    elf = checker.Elf(data)
    bodies = {(s[3], s[4]): s
              for s in elf.symbols if s[1] & 15 == 2 and s[5] and s[3]}
    raws = {elf.indices[name]: raw for name, (_, raw) in elf.sections.items()}
    offsets = {elf.indices[name]: row[4] for name, (row, _) in elf.sections.items()}
    relocations = {}
    for row, raw in elf.sections.values():
        if row[1] == 9 and row[7] in {key[0] for key in bodies}:
            for at in range(0, len(raw), 16):
                address, info = struct.unpack_from('<QQ', raw, at)
                relocations[row[7], address] = (info & 0xffffffff, elf.symbols[info >> 32])
    return elf, raws, offsets, bodies, relocations


def only(bodies, name):
    matches = [key for key, symbol in bodies.items() if symbol[0] == name]
    assert len(matches) == 1, f'expected one defined {name}, saw {len(matches)}'
    return matches[0]


def body_of(raws, bodies, key):
    symbol = bodies[key]
    return raws[key[0]][key[1]:key[1] + symbol[5]]


def frame_of(body):
    insns = [struct.unpack_from('<BBhi', body, at) for at in range(0, len(body), 8)]
    depth, deepest = 0, None
    for index, (op, reg, offset, immediate) in enumerate(insns):
        if ((op & 7 in (2, 3) and reg & 15 == 10)
                or (op & 7 == 1 and reg >> 4 == 10)) and offset < 0:
            if -offset > depth:
                depth, deepest = -offset, ('off', index)
        if (index and op == 0x07 and immediate < 0
                and insns[index - 1][:2] == (0xbf, 0xa0 | (reg & 15))):
            if -immediate > depth:
                depth, deepest = -immediate, ('imm', index)
    return depth, deepest, insns


def file_offset(offsets, key, index, field):
    return offsets[key[0]] + key[1] + index * 8 + field


def pseudo_calls(raws, offsets, bodies, relocations, key):
    body = body_of(raws, bodies, key)
    calls = []
    for index in range(0, len(body) // 8):
        op, reg, _, immediate = struct.unpack_from('<BBhi', body, index * 8)
        if op != 0x85 or reg >> 4 != 1:
            continue
        relocation = relocations.get((key[0], key[1] + index * 8))
        if relocation and relocation[0] == 10:
            target = relocation[1]
            resolved = (target[3], target[4] + (immediate + 1) * 8)
        elif relocation:
            raise AssertionError(f'unknown call relocation in {bodies[key][0]}')
        else:
            resolved = (key[0], key[1] + index * 8 + (immediate + 1) * 8)
        assert resolved in bodies, f'unresolved call in {bodies[key][0]}'
        calls.append((index, resolved, file_offset(offsets, key, index, 4)))
    return calls


def longest_chain(raws, bodies, relocations, offsets, root):
    frames = {}

    def frame(key):
        if key not in frames:
            frames[key] = frame_of(body_of(raws, bodies, key))[0]
        return frames[key]

    done = {}

    def visit(key, path):
        assert key not in path, f'call cycle through {bodies[key][0]}'
        if key in done:
            return done[key]
        best, best_path = 0, ()
        for _, target, _ in pseudo_calls(raws, offsets, bodies, relocations, key):
            total, sub = visit(target, path + (key,))
            if total > best:
                best, best_path = total, sub
        # Conservative 32 B floor (>= kernel): round every subprogram on
        # the path up to 32 bytes with a 32-byte floor, even a stackless
        # leaf: round_up(max(depth, 1), 32) per check_max_stack_depth. An
        # empty frame still costs a level, so the static chain counts it
        # too.
        rounded = ((max(frame(key), 1) + 31) // 32) * 32
        done[key] = (rounded + best, (bodies[key][0],) + best_path)
        return done[key]

    return visit(root, ())


def check_maps(report, diagnostic=False, wide=False, marker=False):
    allowed = checker.DIAGNOSTIC_GLOBAL_HELPERS if diagnostic else frozenset()
    maps, programs, symbols = checker.inspect(sys.argv[1], allowed)
    variant = None
    if diagnostic or wide:
        # Explicit feature mode: allow only its exact decoder helpers, then
        # require the entire frozen map/program/symbol inventory for the
        # exact capacity/metadata profile. Plain 'frames' keeps its
        # object-relative checks below with no frozen comparison. The
        # wide release object carries the marker set; marker-off wide
        # builds keep the marker-free variant.
        if wide and not diagnostic:
            variant = 'wide' if marker else 'wide-default'
        else:
            variant = ('wide-' if wide else '') + ('diagnostic' if diagnostic else 'default')
    if variant:
        checker.validate_inventory(variant, maps, programs, symbols)
    for name in ('OBJECT_START', 'OBJECT_DESCRIPTORS', 'OBJECT_ZERO'):
        assert name in maps, f'missing owned map {name}'
    start = maps['OBJECT_START']
    assert (start['type'], start['key_size'], start['value_size'], start['flags']) == (1, 16, 432, 0), start
    assert start['max_entries'] == maps['START']['max_entries'], (start, maps['START'])
    descriptors = maps['OBJECT_DESCRIPTORS']
    assert (descriptors['type'], descriptors['key_size'], descriptors['value_size'],
            descriptors['max_entries'], descriptors['flags']) == (2, 4, 16, 105, 128), descriptors
    zero = maps['OBJECT_ZERO']
    assert (zero['type'], zero['key_size'], zero['value_size'],
            zero['max_entries'], zero['flags']) == (2, 4, 432, 1, 128), zero
    for name in ('OBJECT_START', 'OBJECT_DESCRIPTORS', 'OBJECT_ZERO', 'START'):
        got = maps[name]
        report.append(f"map {name}: type={got['type']} key={got['key_size']} "
                      f"value={got['value_size']} max={got['max_entries']} flags={got['flags']}")


def check_leaves(data, report):
    elf, raws, offsets, bodies, relocations = bodies_and_relocations(data)
    text = elf.indices['.text']
    leaves = {}
    # No monolithic native drain exists: query plus retire is the drain, so
    # the retired name stays out of the object. Re-adding it nests one level
    # deeper than the call-chain budget below allows.
    for missing in ('p11_object_return_remove',):
        matches = [key for key, symbol in bodies.items() if symbol[0] == missing]
        assert not matches, f'{missing} must stay out of the BPF object'
        report.append(f'absent {missing}: query-plus-retire drain pinned')
    # The constructor keeps the existing scalar lease/refund boundaries for
    # admission complexity. Query and fault remain true leaves. All own frames
    # stay bounded, and complete constructor paths count in the root budget.
    for name in ('p11_owner_start_begin', 'p11_owner_start_aggregate', 'p11_object_side_get', 'p11_object_fault'):
        key = only(bodies, name)
        symbol = bodies[key]
        assert symbol[3] == text and symbol[5], f'{name} must be a defined .text function'
        depth, deepest, _ = frame_of(body_of(raws, bodies, key))
        assert depth <= LEAF_FRAME_BOUND, f'{name} frame {depth} exceeds {LEAF_FRAME_BOUND}'
        leaves[name] = (key, depth, deepest)
        report.append(f'helper {name}: frame={depth}')
        nested = pseudo_calls(raws, offsets, bodies, relocations, key)
        if name in ('p11_owner_start_begin', 'p11_owner_start_aggregate'):
            children = {bodies[target][0] for _, target, _ in nested}
            assert children == {'p11_owner_lease', 'p11_owner_refund'}, \
                f'{name} must retain only scalar lease/refund children: {children}'
            if name == 'p11_owner_start_aggregate':
                # Aggregate creates no identity/side custody. Ambiguous old
                # invocations may still require checked side retirement.
                maps_section = elf.indices['.maps']
                map_names = {symbol[4]: symbol[0] for symbol in elf.symbols
                             if symbol[3] == maps_section and symbol[1] & 15 == 1}
                referenced = set()
                map_loads = {}
                for (section, address), (kind, target) in relocations.items():
                    if section != key[0] or not key[1] <= address < key[1]+symbol[5] or kind != 1:
                        continue
                    immediate = struct.unpack_from('<i', raws[section], address+4)[0]
                    mapped = (map_names.get(target[4]+immediate)
                              if target[1] & 15 == 3 and target[3] == maps_section else target[0])
                    referenced.add(mapped)
                    map_loads[address] = mapped
                assert {'START', 'OBJECT_ZERO'} <= referenced, f'aggregate zero-prefix maps: {referenced}'
                assert 'TASK_COOKIE' not in referenced, f'aggregate identity mint: {referenced}'
                _, _, instructions = frame_of(body_of(raws, bodies, key))
                updates = [index for index, (op, reg, _, immediate) in enumerate(instructions)
                           if op == 0x85 and reg >> 4 == 0 and immediate == 2]
                assert len(updates) == 1, f'aggregate must have only its START insert: {updates}'
                for update in updates:
                    destination = None
                    for index in range(update-1, -1, -1):
                        op, reg, _, _ = instructions[index]
                        if op == 0x85:
                            break
                        if reg & 15 == 1 and (op == 0x18 or op & 7 in (1, 4, 7)):
                            destination = map_loads.get(key[1]+index*8) if op == 0x18 else None
                            break
                    assert destination == 'START', f'aggregate side/unproven insertion: {destination}'
                assert not any(op == 0x85 and reg >> 4 == 0 and immediate in (4, 112, 114)
                               for op, reg, _, immediate in instructions), 'aggregate target read'
        else:
            assert not nested, f'{name} must make no nested BPF call'
    return leaves


# Aggregate (struct/union/array) BTF returns lower by hidden out-pointer
# (sret): the machine arguments shift up one register against the BTF
# prototype, and kernels that check static-subprogram arguments against
# BTF struct types refuse the misaligned pointers (6.6 refuses p11_return
# for exactly this when a new outline returns a tuple). New outlines must
# return scalars; the four pre-existing sites below load on every
# supported kernel and stay grandfathered (name prefixes; pinned
# present so the list cannot rot silently).
GRANDFATHERED_AGGREGATE_RETURNS = (
    'scope_auth',
    'take_export_state',
    'take_selection_state',
    'classify_derive_mechanism_3C_',
)


def btf_resolve(btf, tid):
    while True:
        node = btf.types[tid]
        if node[0] not in (8, 9, 10, 11, 17, 18):
            return node
        tid = node[2]


def check_function_abis(data, report):
    elf = checker.Elf(data)
    btf = checker.Btf(elf.sections['.BTF'][1])
    functions = [node for node in btf.types[1:] if node[0] == 12]
    assert functions, 'missing emitted BTF functions'
    names = {node[1] for node in functions}
    expected = {'object_fill_return', 'object_emit_find', 'object_emit_get_attributes'}
    assert expected <= names, f'missing actual return wrappers: {expected - names}'
    over = []
    agg = []
    for node in functions:
        proto = btf.types[node[2]]
        assert proto[0] == 13, f'{node[1]} missing emitted FUNC_PROTO'
        if proto[3] > 5:
            over.append((node[1], proto[3]))
        if proto[2]:
            ret = btf_resolve(btf, proto[2])
            if ret[0] in (3, 4, 5) and not node[1].startswith(GRANDFATHERED_AGGREGATE_RETURNS):
                agg.append((node[1], ret[0], ret[2]))
        if node[1] in expected:
            report.append(f'BPF ABI {node[1]}: {proto[3]} arguments')
    assert not over, f'emitted BPF functions exceed five-register ABI: {over}'
    assert not agg, f'emitted BPF functions return aggregates by out-pointer: {agg}'
    for prefix in GRANDFATHERED_AGGREGATE_RETURNS:
        assert any(name.startswith(prefix) for name in names), \
            f'grandfathered aggregate return {prefix} vanished; drop it from the list'
    report.append(f'BPF ABI: all {len(functions)} emitted functions <=5 arguments')
    report.append('BPF ABI: no new aggregate (out-pointer) returns beyond the grandfathered four')


def check_roots(data, report):
    elf, raws, offsets, bodies, relocations = bodies_and_relocations(data)
    roots = sorted(key for key, symbol in bodies.items()
                   if symbol[0] in ('p11_return', 'sched_process_exec', 'sched_process_exit')
                   or symbol[0] == 'p11_entry' or symbol[0].startswith('p11_entry_'))
    assert roots, 'missing entry/return/exec/exit roots'
    assert any(bodies[key][0] == 'p11_return' for key in roots), 'missing p11_return root'
    for key in roots:
        total, path = longest_chain(raws, bodies, relocations, offsets, key)
        body = body_of(raws, bodies, key)
        depth = frame_of(body)[0]
        assert total <= ROOT_CHAIN_BOUND, \
            f"{bodies[key][0]} call chain {total} exceeds {ROOT_CHAIN_BOUND}: {' > '.join(path)}"
        report.append(f"root {bodies[key][0]}: frame={depth} insns={len(body) // 8} "
                      f'chain={total} path={" > ".join(path)}')
    return roots


def fault_calls_to(data, root_name):
    elf, raws, offsets, bodies, relocations = bodies_and_relocations(data)
    fault = only(bodies, 'p11_object_fault')
    root = only(bodies, root_name)
    # Outlined return branches remain part of the root's fault obligation.
    # Walk the actual reachable graph; never substitute a symbol-presence check.
    pending = [root]
    visited = set()
    calls = []
    while pending:
        caller = pending.pop()
        if caller in visited:
            continue
        visited.add(caller)
        for call in pseudo_calls(raws, offsets, bodies, relocations, caller):
            if call[1] == fault:
                calls.append(call)
            else:
                pending.append(call[1])
    return calls


def check_frames(data, report, diagnostic=False, wide=False, marker=False):
    check_maps(report, diagnostic, wide, marker)
    leaves = check_leaves(data, report)
    check_roots(data, report)

    def mutate_frame(named, over):
        key, _, deepest = leaves[named]
        assert deepest, f'no measurable addressing in {named}'
        bad = bytearray(data)
        kind, index = deepest
        at = file_offset(offsets_for(data), key, index, 2 if kind == 'off' else 4)
        struct.pack_into('<h' if kind == 'off' else '<i', bad, at, -over)
        return bad

    def offsets_for(raw):
        _, _, offsets, _, _ = bodies_and_relocations(raw)
        return offsets

    for named in ('p11_owner_start_begin', 'p11_owner_start_aggregate', 'p11_object_fault'):
        bad = mutate_frame(named, LEAF_FRAME_BOUND + 1)
        try:
            check_leaves(bytes(bad), [])
        except AssertionError:
            pass
        else:
            raise AssertionError(f'over-budget {named} frame accepted')
    elf, raws, offsets, bodies, _ = bodies_and_relocations(data)
    fault = only(bodies, 'p11_object_fault')
    body = body_of(raws, bodies, fault)
    call_at = next(index for index in range(len(body) // 8)
                   if struct.unpack_from('<BBhi', body, index * 8)[0] == 0x85)
    bad = bytearray(data)
    bad[file_offset(offsets, fault, call_at, 1)] = 0x10
    try:
        check_leaves(bytes(bad), [])
    except AssertionError:
        pass
    else:
        raise AssertionError('nested fault call accepted')
    entry = only(bodies, 'p11_return')
    depth = frame_of(body_of(raws, bodies, entry))[0]
    assert depth, 'no measurable addressing in p11_return'
    _, deepest, _ = frame_of(body_of(raws, bodies, entry))
    kind, index = deepest
    bad = bytearray(data)
    struct.pack_into('<h' if kind == 'off' else '<i', bad,
                     file_offset(offsets, entry, index, 2 if kind == 'off' else 4),
                     -(ROOT_CHAIN_BOUND + 1))
    try:
        check_roots(bytes(bad), [])
    except AssertionError:
        pass
    else:
        raise AssertionError('over-budget return chain accepted')
    report.append('frames, chains and three mutations refuse as required')


def check_journal_frames(data, report, p0=False):
    # Journal-object frame bound (v0.8.0 keymeta Task 2, spec section 8.5):
    # the same unmodified 512-byte call-chain limit covers the base
    # pair plus the length pair (FULL) or the base pair alone (P0,
    # which omits the length programs). Map shapes ride the
    # contracts/flavor checks, not this mode.
    elf, raws, offsets, bodies, relocations = bodies_and_relocations(data)
    base = ['p11_entry_journal', 'p11_return_journal']
    length = ['p11_entry_journal_length', 'p11_return_journal_length']
    for name in base:
        only(bodies, name)
    if p0:
        for name in length:
            matches = [key for key, symbol in bodies.items() if symbol[0] == name]
            assert not matches, f'P0 journal must omit {name}'
        roots = base
    else:
        for name in length:
            only(bodies, name)
        roots = base + length
    for name in roots:
        key = only(bodies, name)
        total, path = longest_chain(raws, bodies, relocations, offsets, key)
        depth = frame_of(body_of(raws, bodies, key))[0]
        assert total <= ROOT_CHAIN_BOUND, \
            f'{name} chain {total} exceeds {ROOT_CHAIN_BOUND}: {" -> ".join(path)}'
        report.append(f'journal root {name}: chain={total} own-frame={depth}')
    report.append('journal frames, chains and pair presence refuse as required')


def check_return_fault(data, report):
    calls = fault_calls_to(data, 'p11_return')
    assert calls, 'p11_return must call the fault leaf on terminal-drain failure'
    report.append(f'root p11_return: {len(calls)} reachable fault call site(s)')
    _, _, _, bodies, _ = bodies_and_relocations(data)
    for suffix in ('ordinary_return', 'object_return'):
        names = [symbol[0] for symbol in bodies.values() if suffix in symbol[0]]
        assert len(names) == 1, f'expected exactly one outlined {suffix}: {names}'
        branch_calls = fault_calls_to(data, names[0])
        assert branch_calls, f'{suffix} must propagate its checked-retire failure to fault'
        report.append(f'branch {suffix}: {len(branch_calls)} reachable fault call site(s)')


def check_exec_exit_fault(data, report):
    for root in ('sched_process_exec', 'sched_process_exit'):
        calls = fault_calls_to(data, root)
        assert len(calls) == 1, f'{root} must make one sequential fault call, saw {len(calls)}'
        report.append(f'root {root}: one sequential fault call')
    cleanup = fault_calls_to(data, 'p11_owner_cleanup')
    assert not cleanup, 'cleanup must not nest the fault call'
    report.append('cleanup nests no fault call')


def scrub_flow(instructions, map_loads, callback=False):
    graph = {}
    pc = 0
    while pc < len(instructions):
        op, _, offset, immediate = instructions[pc]
        size = 2 if op == 0x18 else 1
        if size == 2:
            assert pc + 1 < len(instructions) and instructions[pc + 1][0] == 0
        if op == 0x95:
            targets = []
        elif op == 0x05:
            targets = [pc + 1 + offset]
        elif op == 0x06:
            targets = [pc + 1 + immediate]
        elif op & 7 in (5, 6) and op != 0x85:
            targets = [pc + 1, pc + 1 + offset]
        else:
            targets = [pc + size]
        graph[pc] = targets
        pc += size
    assert all(target in graph for targets in graph.values() for target in targets)
    initial = [None] * 10 + [('stack', 0)]
    if callback:
        initial[2] = ('context', 0)
    states = {0: tuple(initial)}
    pending = [0]
    while pending:
        pc = pending.pop()
        before = states[pc]
        values = list(before)
        op, reg, offset, immediate = instructions[pc]
        dst, src = reg & 15, reg >> 4
        if op == 0x85:
            values[:6] = [None] * 6
        elif op & 7 == 3 and op & 0xe0 == 0xc0:
            # Atomic fetch writes its source (CMPXCHG writes r0); the
            # non-fetch add has no implicit register result.
            if immediate & 0xf0 == 0xf0:
                values[0] = None
            elif immediate & 1:
                values[src] = None
        elif op & 7 in (0, 1, 4, 7):
            value = None
            if op == 0x18:
                value = map_loads.get(pc)
                if value is None:
                    value = ((immediate & 0xffffffff)
                             | ((instructions[pc + 1][3] & 0xffffffff) << 32))
            elif op in (0xb4, 0xb7) and offset == 0:
                value = immediate & ((1 << (32 if op == 0xb4 else 64)) - 1)
            elif op == 0xbf and offset == 0:
                value = before[src]
            elif op == 0xbc and offset == 0 and isinstance(before[src], int):
                value = before[src] & 0xffffffff
            elif op == 0x07 and offset == 0:
                if isinstance(before[dst], int):
                    value = (before[dst] + immediate) & ((1 << 64) - 1)
                elif before[dst] and before[dst][0] in ('stack', 'context'):
                    value = (before[dst][0], before[dst][1] + immediate)
            values[dst] = value
        after = tuple(values)
        for target in graph[pc]:
            previous = states.get(target)
            merged = (after if previous is None else
                      tuple(left if left == right else None
                            for left, right in zip(previous, after)))
            if previous != merged:
                states[target] = merged
                pending.append(target)
    predecessors = {pc: [] for pc in graph}
    for pc, targets in graph.items():
        for target in targets:
            predecessors[target].append(pc)
    return states, predecessors


def complete_side_scrubs(data, name='p11_owner_cleanup'):
    elf, raws, offsets, bodies, relocations = bodies_and_relocations(data)
    callback = name != 'p11_owner_cleanup'
    key = only(bodies, name)
    body = body_of(raws, bodies, key)
    instructions = [struct.unpack_from('<BBhi', body, at)
                    for at in range(0, len(body), 8)]
    # Name actual relocated map arguments, including native section-symbol
    # relocations. A nearby string/symbol is not a map-argument proof.
    maps = {(symbol[3], symbol[4]): symbol[0] for symbol in elf.symbols
            if symbol[1] & 15 == 1
            and symbol[3] in {elf.indices.get('.maps'), elf.indices.get('maps')}}
    map_loads = {}
    for pc, (op, _, _, immediate) in enumerate(instructions):
        relocation = relocations.get((key[0], key[1] + pc * 8))
        if relocation and relocation[0] == 1:
            target = relocation[1]
            name = maps.get((target[3], target[4] + immediate))
            assert op == 0x18 and name, 'scrub map relocation must name an exact map'
            map_loads[pc] = ('map', name)
    states, predecessors = scrub_flow(instructions, map_loads, callback)
    old_loops = [pc for pc, (op, _, offset, immediate) in enumerate(instructions)
                 if op & 7 in (5, 6) and offset < 0 and immediate == 432]
    assert not old_loops, f'side scrub retains 54-word backedge(s): {old_loops}'
    deletes = [pc for pc, (op, reg, _, immediate) in enumerate(instructions)
               if op == 0x85 and reg >> 4 == 0 and immediate == 3]
    assert deletes, 'cleanup must perform actual deletions'
    side_deletes, stores = [], set()
    for deleted in deletes:
        assert states[deleted][1] and states[deleted][1][0] == 'map', \
            'cleanup deletion has an unproven map argument'
        if states[deleted][1] != ('map', 'OBJECT_START'):
            continue
        side_deletes.append(deleted)
        delete_key = states[deleted][2]
        assert (delete_key == ('context', 16) if callback
                else delete_key and delete_key[0] == 'stack'), \
            'side deletion needs its actual stack or callback-context key'
        pending = [(pc, None, 424, (), frozenset({deleted}))
                   for pc in predecessors[deleted]]
        proved = 0
        while pending:
            pc, pointer, wanted, stack_writes, ancestors = pending.pop()
            assert pc not in ancestors, 'side scrub path must be loop-free'
            ancestors = ancestors | {pc}
            op, reg, offset, immediate = instructions[pc]
            dst, src = reg & 15, reg >> 4
            if op == 0x85:
                assert (reg >> 4 == 0 and immediate == 1
                        and states[pc][1] == ('map', 'OBJECT_START')), \
                    'scrub must reach the exact side lookup without an intervening call'
                assert wanted == -8 and pointer == (0, 0), \
                    'side deletion requires all 54 ordered zero stores to its lookup result'
                assert states[pc][2] == delete_key, 'scrub and deletion must use the same key'
                assert not any(origin == delete_key[0] and at < delete_key[1] + 16
                               and delete_key[1] < at + width
                               for origin, at, width in stack_writes), 'side key changed after lookup'
                proved += 1
                continue
            if op & 7 in (2, 3):
                base = states[pc][dst]
                width = {0: 4, 8: 2, 16: 1, 24: 8}[op & 0x18]
                if base and base[0] in ('stack', 'context'):
                    stack_writes += ((base[0], base[1] + offset, width),)
                else:
                    assert op in (0x7a, 0x7b), 'side scrub requires full-width ordinary stores'
                    if pointer is None:
                        pointer = (dst, 0)
                    assert pointer[0] == dst and pointer[1] + offset == wanted, \
                        'side scrub has a missing, reordered, extra or foreign word'
                    zero = (immediate == 0 if op == 0x7a else states[pc][src] == 0)
                    assert zero, 'every side scrub store must be proven zero'
                    stores.add(pc)
                    wanted -= 8
            elif pointer is not None and op & 7 in (0, 1, 4, 7) and dst == pointer[0]:
                if op == 0xbf and offset == 0:
                    pointer = (src, pointer[1])
                elif op == 0x07 and offset == 0:
                    pointer = (dst, pointer[1] + immediate)
                else:
                    raise AssertionError('side scrub pointer was clobbered or truncated')
            assert predecessors[pc], 'side scrub must originate at an actual side lookup'
            pending.extend((previous, pointer, wanted, stack_writes, ancestors)
                           for previous in predecessors[pc])
        assert proved, 'side deletion has no proven scrub path'
    assert side_deletes and len(stores) >= 54, 'missing real complete side scrub'
    return key, offsets, instructions, stores, side_deletes


def check_scrub_body(data, report, name):
    key, offsets, instructions, stores, deletes = complete_side_scrubs(data, name)
    ordered = sorted(stores)
    first = ordered[0]
    op, reg, offset, immediate = instructions[first]
    assert op == 0x7b, 'actual volatile scrub must have a source-register store'
    mutations = {
        'missing word': (0xb7, 5, 0, 0),
        'nonzero word': (0x7a, reg & 15, offset, 1),
        'unknown zero source': (op, 0xa0 | (reg & 15), offset, immediate),
        'wrong word': (op, reg, offset + 8, immediate),
        'outside side': (op, reg, 432, immediate),
        'foreign destination': (op, (reg & 0xf0) | 10, offset, immediate),
        'early delete': (0x85, 0, 0, 3),
    }
    for label, replacement in mutations.items():
        bad = bytearray(data)
        struct.pack_into('<BBhi', bad, file_offset(offsets, key, first, 0), *replacement)
        assert bytes(bad) != data, f'{label} must change actual instructions'
        try:
            complete_side_scrubs(bytes(bad), name)
        except AssertionError:
            pass
        else:
            raise AssertionError(f'{label} scrub mutation accepted')
    bad = bytearray(data)
    second = ordered[1]
    left, right = (file_offset(offsets, key, pc, 0) for pc in (first, second))
    bad[left:left + 8], bad[right:right + 8] = bad[right:right + 8], bad[left:left + 8]
    try:
        complete_side_scrubs(bytes(bad), name)
    except AssertionError:
        pass
    else:
        raise AssertionError('reordered scrub mutation accepted')
    report.append(f'{name}: {len(deletes)} actual side deletion(s), {len(stores)} '
                  'complete ordered zero stores; eight actual mutations refused')


def check_scrubs(data, report, wide=False):
    # Both capacities sweep through bpf_loop; the bound is the slot count
    # (2112 wide, 512 default). Pin the actual helper-bound callback
    # references, not nearby symbols.
    bound = 2112 if wide else 512
    _, raws, _, bodies, relocations = bodies_and_relocations(data)
    root = only(bodies, 'p11_owner_cleanup')
    body = body_of(raws, bodies, root)
    instructions = [struct.unpack_from('<BBhi', body, at)
                    for at in range(0, len(body), 8)]
    calls = [pc for pc, insn in enumerate(instructions)
             if insn == (0x85, 0, 0, 181)]
    names = ['owner_cleanup_start_callback', 'owner_cleanup_orphan_callback']
    assert len(calls) == 2, 'cleanup needs both real bounded helper calls'
    for pc, name in zip(calls, names):
        assert instructions[pc - 4] == (0xb7, 1, 0, bound), \
            'cleanup helper must cover every slot'
        assert instructions[pc - 1] == (0xb7, 4, 0, 0), 'loop flags must be zero'
        op, reg, offset, immediate = instructions[pc - 3]
        assert (op, reg, offset) == (0x18, 2, 0), 'helper callback must be argument two'
        relocation = relocations.get((root[0], root[1] + (pc - 3) * 8))
        assert relocation and relocation[0] == 1, 'callback needs its actual relocation'
        target = relocation[1]
        assert (target[3], target[4] + immediate) == only(bodies, name), \
            'cleanup helper must call the corresponding cleanup callback'
    for name in names:
        check_scrub_body(data, report, name)


def main():
    data = Path(sys.argv[1]).read_bytes()
    mode = sys.argv[2]
    report = []
    if mode in ('frames', 'frames-diagnostic', 'frames-wide', 'frames-wide-marker',
                'frames-wide-diagnostic'):
        check_frames(data, report, diagnostic='diagnostic' in mode, wide='wide' in mode,
                     marker=mode == 'frames-wide-marker')
    elif mode == 'function-abis':
        check_function_abis(data, report)
    elif mode in ('scalar-globals', 'scalar-globals-p0'):
        elf = checker.Elf(data)
        checker.validate_object_capture_globals(elf)
        checker.validate_object_capture_reachability(elf, full=mode == 'scalar-globals')
        report.append('scalar capture globals: exact u64 ABI, private reads and root reachability checked')
    elif mode == 'return-fault':
        check_return_fault(data, report)
    elif mode == 'exec-exit-fault':
        check_exec_exit_fault(data, report)
    elif mode in ('scrubs', 'scrubs-wide'):
        check_scrubs(data, report, wide=mode == 'scrubs-wide')
    elif mode in ('journal-frames', 'journal-frames-p0'):
        check_journal_frames(data, report, p0=(mode == 'journal-frames-p0'))
    else:
        raise AssertionError(f'unknown checker mode {mode}')
    print('\n'.join(report))


main()
"##;
