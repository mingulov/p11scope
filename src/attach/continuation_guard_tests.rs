//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! SG-T7B guard (owner ruling B, 2026-09-25): the two tail-call
//! continuations release the stop-gate admission their caller took, so
//! they must never be attached directly. A direct attach would release
//! without entering, wrap the gate's count into the stop bit mid-capture,
//! and turn a proven quiescence into a false one. Every Detailed
//! direct-attach selector is driven here over its whole input space, and
//! the only by-name lookups of either continuation are pinned to the
//! tail-call publication.

use super::*;

const CONTINUATIONS: [&str; 2] = ["interface_list_worker", "p11_entry_template_second"];

fn semantics_shapes() -> Vec<SlotSemantics> {
    let base = SlotSemantics::COUNT_ONLY;
    let mut template_pair = base;
    template_pair.template0_arg = 1;
    template_pair.template1_arg = 2;
    let mut template_types = base;
    template_types.semantic_flags |= p11scope_ebpf_common::semantic_flags::TEMPLATE0_TYPES_ONLY;
    let mut template = base;
    template.template0_arg = 1;
    vec![base, template_pair, template_types, template]
}

#[test]
fn tail_call_continuations_are_never_selected_for_direct_attach() {
    let mut selected = BTreeSet::new();
    for policy in [
        CapturePolicy::Allowlisted,
        CapturePolicy::UnsafeUnvalidatedMetadata,
        CapturePolicy::AggregateOnly,
    ] {
        for object_has_unsafe in [false, true] {
            for abi in [ElfAbi::Lp64, ElfAbi::Ilp32] {
                for semantics in semantics_shapes() {
                    let program = entry_program(&semantics, policy, object_has_unsafe, abi);
                    assert!(
                        static_probe_side(program).is_some(),
                        "{program} is a static endpoint"
                    );
                    selected.insert(program);
                }
            }
        }
    }
    selected.insert("p11_return");
    for abi in [
        HookAbi::FunctionList,
        HookAbi::InterfaceList,
        HookAbi::Interface,
    ] {
        let (entry, ret) = export_programs(abi);
        selected.extend([entry, ret]);
    }
    let mut lifecycle = Vec::new();
    attach_lifecycle_with(
        &mut lifecycle,
        |attached, program| {
            attached.push(program);
            Ok(())
        },
        |_, _, ()| Ok(()),
    )
    .unwrap();
    selected.extend(lifecycle);
    // The dynamic loader hook is its own literal (`attach_dynamic_loader`).
    selected.insert("dl_debug_state");
    for continuation in CONTINUATIONS {
        assert!(
            !selected.contains(continuation),
            "{continuation} must never be attached directly: {selected:?}"
        );
        assert_eq!(static_probe_side(continuation), None, "{continuation}");
    }
    // The selectors still reach every directly attached Detailed program.
    let attachable: BTreeSet<&str> = DEFAULT_PROGRAMS
        .iter()
        .chain(UNSAFE_PROGRAMS.iter())
        .copied()
        .filter(|program| !CONTINUATIONS.contains(program))
        .collect();
    assert_eq!(selected, attachable);
}

/// The publication half of the continuation lookup guard over one
/// parser-located body: the by-name lookup must sit inside tail-call
/// publication, not merely somewhere in the file.
fn check_publication_lookup(publication: &str, continuation: &str) -> Result<(), String> {
    let lookup = format!(".program(\"{continuation}\")");
    if publication.contains(&lookup) {
        Ok(())
    } else {
        Err(format!(
            "{lookup} is not looked up for tail-call publication"
        ))
    }
}

fn write_fixture_file(dir: &tempfile::TempDir, rel: &str, text: &str) {
    let path = dir.path().join(rel);
    std::fs::create_dir_all(path.parent().expect("fixture parent")).expect("fixture dirs");
    std::fs::write(&path, text).expect("fixture writes");
}

/// Killing fixture: the continuation lookup sits in a later item
/// while the publication body is empty.
#[test]
fn publication_check_rejects_lookup_outside_publication() {
    let dir = tempfile::tempdir().expect("fixture tempdir");
    write_fixture_file(
        &dir,
        "src/fx.rs",
        "fn publish_and_freeze_tail_calls() {\n}\n\nfn innocent_later_item() {\n    let _ = tails.program(\"interface_list_worker\");\n}\n",
    );
    let body = crate::test_support::split_sources::item_inner_at(
        dir.path(),
        "src/fx.rs",
        "fn publish_and_freeze_tail_calls",
    );
    assert!(check_publication_lookup(&body, "interface_list_worker").is_err());
}

#[test]
fn tail_call_continuations_are_looked_up_only_for_tail_call_publication() {
    let source = crate::test_support::split_sources::read("src/attach.rs");
    let publication = crate::test_support::split_sources::item_inner(
        "src/attach.rs",
        "fn publish_and_freeze_tail_calls",
    );
    for continuation in CONTINUATIONS {
        let lookup = format!(".program(\"{continuation}\")");
        assert_eq!(source.matches(&lookup).count(), 1, "{lookup}");
        check_publication_lookup(publication, continuation).unwrap();
        for direct in [
            format!(".program_mut(\"{continuation}\")"),
            format!("attach(\"{continuation}\""),
        ] {
            assert!(!source.contains(&direct), "{direct}");
        }
    }
}
