
/// Task 7 read gate (spec §17.1 layer 3): the shared return adapter
/// — the exact body the BPF return calls — reads through a
/// faulting memory model, so a widened read faults instead of
/// merely missing the pin. Every (kind, layout) case emits over
/// its exact span; a window shrunk by one byte where reads reach
/// the span edge, a hole punched in any pinned range, and a NULL
/// pointer each resolve unavailable. Expected spans and ranges are
/// transcribed from the spec, not from the implementation consts.
#[test]
#[allow(clippy::type_complexity)]
fn task7_info_reads_fault_outside_their_spans() {
    use p11scope_ebpf_common::LinuxLayout::{Ilp32, Lp64};
    use p11scope_ebpf_common::inventory_info::{
        INFO_KIND_MECHANISM, INFO_KIND_PROVIDER, INFO_KIND_TOKEN, INFO_LAYOUT_ILP32,
        INFO_LAYOUT_LP64, INFO_PAYLOAD_MAX,
    };
    use p11scope_ebpf_common::object_flow::{InfoReturnVerdict, InfoStart, adapter_info_return};
    use p11scope_ebpf_common::{FnByteReader, LinuxLayout};
    // (kind, layout, layout code, span, ranges in struct order,
    // reads_reach_span_end)
    let cases: [(u8, LinuxLayout, u8, u64, &[(u16, u16)], bool); 6] = [
        (
            INFO_KIND_PROVIDER,
            Lp64,
            INFO_LAYOUT_LP64,
            88,
            &[(0, 34), (40, 42)],
            false,
        ),
        (
            INFO_KIND_PROVIDER,
            Ilp32,
            INFO_LAYOUT_ILP32,
            76,
            &[(0, 34), (36, 38)],
            false,
        ),
        (
            INFO_KIND_TOKEN,
            Lp64,
            INFO_LAYOUT_LP64,
            208,
            &[(32, 48), (96, 8), (136, 16), (184, 4)],
            false,
        ),
        (
            INFO_KIND_TOKEN,
            Ilp32,
            INFO_LAYOUT_ILP32,
            160,
            &[(32, 48), (96, 4), (116, 8), (140, 4)],
            false,
        ),
        (
            INFO_KIND_MECHANISM,
            Lp64,
            INFO_LAYOUT_LP64,
            24,
            &[(0, 24)],
            true,
        ),
        (
            INFO_KIND_MECHANISM,
            Ilp32,
            INFO_LAYOUT_ILP32,
            12,
            &[(0, 12)],
            true,
        ),
    ];
    for (kind, layout, layout_code, span, ranges, reaches_end) in cases {
        let label = format!("kind {kind} layout {layout_code}");
        let base = 0x5000u64;
        let stash = InfoStart {
            info_ptr: base,
            slot: 3,
            mechanism: 5,
            kind,
            layout: layout_code,
            reserved: [0; 6],
        };
        // Over the exact span: emits, and every read lands inside.
        let mut observed = Vec::new();
        let mut payload = [0u8; INFO_PAYLOAD_MAX];
        let verdict = {
            let observed = &mut observed;
            let mut reader = FnByteReader(|address: u64, _layout: LinuxLayout, out: &mut [u8]| {
                let offset = address.checked_sub(base).unwrap();
                assert!(
                    offset + out.len() as u64 <= span,
                    "{label}: read [{offset}, {}) escapes the {span}-byte span",
                    offset + out.len() as u64,
                );
                observed.push((offset, out.len()));
                out.fill(0xAA);
                Ok(())
            });
            adapter_info_return(&stash, 0, layout, &mut payload, &mut reader)
        };
        assert!(
            matches!(verdict, InfoReturnVerdict::Emit(_)),
            "{label}: emits over its span"
        );
        let expected: Vec<(u64, usize)> = ranges
            .iter()
            .map(|(off, len)| (u64::from(*off), usize::from(*len)))
            .collect();
        assert_eq!(observed, expected, "{label}: reads match the pin");
        // A window shrunk by one byte faults where reads reach the
        // span edge: the gate catches the edge read.
        if reaches_end {
            let mut payload = [0u8; INFO_PAYLOAD_MAX];
            let mut reader = FnByteReader(|address: u64, _layout: LinuxLayout, out: &mut [u8]| {
                let offset = address.checked_sub(base).ok_or(())?;
                if offset + out.len() as u64 > span - 1 {
                    return Err(());
                }
                out.fill(0xAA);
                Ok(())
            });
            assert_eq!(
                adapter_info_return(&stash, 0, layout, &mut payload, &mut reader),
                InfoReturnVerdict::Unavailable,
                "{label}: one byte past the shrunk window faults"
            );
        }
        // A hole in any pinned range resolves unavailable: every
        // pinned byte is really read.
        for (hole_off, hole_len) in ranges {
            let hole_off = u64::from(*hole_off);
            let hole_end = hole_off + u64::from(*hole_len);
            let mut payload = [0u8; INFO_PAYLOAD_MAX];
            let mut reader = FnByteReader(|address: u64, _layout: LinuxLayout, out: &mut [u8]| {
                let offset = address.checked_sub(base).ok_or(())?;
                if offset < hole_end && hole_off < offset + out.len() as u64 {
                    return Err(());
                }
                out.fill(0xAA);
                Ok(())
            });
            assert_eq!(
                adapter_info_return(&stash, 0, layout, &mut payload, &mut reader),
                InfoReturnVerdict::Unavailable,
                "{label}: a hole in range {hole_off}+{hole_len} faults"
            );
        }
        // A NULL pointer joins to nothing through the same gate.
        let null = InfoStart {
            info_ptr: 0,
            ..stash
        };
        let mut payload = [0u8; INFO_PAYLOAD_MAX];
        let mut reader = FnByteReader(|address: u64, _layout: LinuxLayout, out: &mut [u8]| {
            let offset = address.checked_sub(base).ok_or(())?;
            if offset + out.len() as u64 > span {
                return Err(());
            }
            out.fill(0xAA);
            Ok(())
        });
        assert_eq!(
            adapter_info_return(&null, 0, layout, &mut payload, &mut reader),
            InfoReturnVerdict::Unavailable,
            "{label}: NULL reads nothing"
        );
    }
}

/// Killing tests for split-aware ordering: every positional guard
/// below reads through declaration-ordered chunks. Each fixture
/// declares `b_part` before `a_part` while path order sorts the
/// opposite way, so a guard that still follows path order breaks
/// while the declaration-ordered verdict holds.
fn adversarial_split_fixture(dir: &tempfile::TempDir, root_body: &str, b_body: &str, a_body: &str) {
    let root = dir.path().join("src/fx.rs");
    std::fs::create_dir_all(root.parent().expect("src dir")).expect("src creates");
    std::fs::write(&root, format!("mod b_part;\nmod a_part;\n{root_body}")).expect("root writes");
    for (name, body) in [("b_part", b_body), ("a_part", a_body)] {
        let child = dir.path().join(format!("src/fx/{name}.rs"));
        std::fs::create_dir_all(child.parent().expect("child dir")).expect("child dir creates");
        std::fs::write(&child, format!("//! split-from: src/fx.rs\n{body}")).expect("child writes");
    }
}

/// Legacy path-ordered concatenation of chunks: root first, the rest
/// path-sorted, joined like `read`. Demonstrates what the old
/// ordering did to the same chunks; every killing test shows it
/// breaking.
fn legacy_path_join(chunks: &[split_sources::Chunk]) -> String {
    let mut rest: Vec<&split_sources::Chunk> = chunks.iter().skip(1).collect();
    rest.sort_by(|a, b| a.file.cmp(&b.file));
    let mut out = chunks[0].text.clone();
    for chunk in rest {
        if !out.ends_with('\n') && !chunk.text.starts_with('\n') {
            out.push('\n');
        }
        out.push_str(&chunk.text);
    }
    out
}

#[test]
fn prearm_wiring_order_survives_adversarial_split() {
    let dir = tempfile::tempdir().expect("fixture tempdir creates");
    adversarial_split_fixture(
        &dir,
        "fn root() {}\n",
        "fn discover_plan() {\n    prearm_witness::start();\n    set_scope_start_ns();\n}\n",
        "fn resolve_prearm_pieces() {}\n",
    );
    let plan = split_sources::item_inner_at(dir.path(), "src/fx.rs", "fn discover_plan");
    check_prearm_plan(&plan).unwrap();
    let chunks = split_sources::read_chunks_at(dir.path(), "src/fx.rs").expect("fixture validates");
    let legacy = legacy_path_join(&chunks);
    let after = legacy
        .split_once("fn discover_plan(")
        .expect("start exists");
    assert!(
        after.1.find("fn resolve_prearm_pieces(").is_none(),
        "path order puts the section end before its start"
    );
}

#[test]
fn attach_scheduling_order_survives_adversarial_split() {
    let dir = tempfile::tempdir().expect("fixture tempdir creates");
    adversarial_split_fixture(
        &dir,
        "fn root() {}\n",
        "fn attach_targets_observed_with_roots() {\n    collect::<Result<Vec<_>>>()?;\n}\n",
        "fn standard_async_catalog() {}\n",
    );
    let scheduling = split_sources::item_inner_at(
        dir.path(),
        "src/fx.rs",
        "fn attach_targets_observed_with_roots",
    );
    assert!(scheduling.contains("collect::<Result<Vec<_>>>()?"));
    let chunks = split_sources::read_chunks_at(dir.path(), "src/fx.rs").expect("fixture validates");
    let legacy = legacy_path_join(&chunks);
    let after = legacy
        .split_once("fn attach_targets_observed_with_roots(")
        .expect("start exists");
    assert!(
        after.1.find("fn standard_async_catalog").is_none(),
        "path order puts the section end before its start"
    );
}

#[test]
fn abi_routing_section_survives_adversarial_split() {
    let dir = tempfile::tempdir().expect("fixture tempdir creates");
    adversarial_split_fixture(
        &dir,
        "fn root() {}\n",
        "fn prepare_session_with() {\n    let marker = 1;\n}\n",
        "fn publish_tail_calls_with() {}\n",
    );
    let section = split_sources::item_inner_at(dir.path(), "src/fx.rs", "fn prepare_session_with");
    assert!(section.contains("let marker = 1;"));
    let chunks = split_sources::read_chunks_at(dir.path(), "src/fx.rs").expect("fixture validates");
    let legacy = legacy_path_join(&chunks);
    assert!(
        contract_section(
            &legacy,
            "fn prepare_session_with(",
            "fn publish_tail_calls_with",
        )
        .is_err(),
        "path order breaks the contract section"
    );
}

#[test]
fn descriptor_cookie_section_survives_adversarial_split() {
    let dir = tempfile::tempdir().expect("fixture tempdir creates");
    adversarial_split_fixture(
        &dir,
        "fn root() {}\n",
        "fn cookie_first() {\n    let cookie = 1;\n}\n",
        "fn cookie_last() {}\n",
    );
    let section = split_sources::item_inner_at(dir.path(), "src/fx.rs", "fn cookie_first");
    assert!(section.contains("let cookie = 1;"));
    let chunks = split_sources::read_chunks_at(dir.path(), "src/fx.rs").expect("fixture validates");
    let legacy = legacy_path_join(&chunks);
    let after = legacy.split_once("fn cookie_first(").expect("start exists");
    assert!(
        after.1.find("fn cookie_last(").is_none(),
        "path order puts the section end before its start"
    );
}

#[test]
fn host_contract_order_survives_adversarial_split() {
    let dir = tempfile::tempdir().expect("fixture tempdir creates");
    adversarial_split_fixture(
        &dir,
        "fn root() {}\n",
        "fn early_step() {\n    let pause_key = pause_key_for();\n}\n",
        "fn late_step() {\n    Self::start_inner();\n}\n",
    );
    let early = split_sources::item_inner_at(dir.path(), "src/fx.rs", "fn early_step");
    let late = split_sources::item_inner_at(dir.path(), "src/fx.rs", "fn late_step");
    let early_idx = split_sources::item_index_at(dir.path(), "src/fx.rs", "fn early_step");
    let late_idx = split_sources::item_index_at(dir.path(), "src/fx.rs", "fn late_step");
    assert!(early.contains("let pause_key = pause_key_for("));
    assert!(late.contains("Self::start_inner("));
    assert!(early_idx < late_idx);
    let chunks = split_sources::read_chunks_at(dir.path(), "src/fx.rs").expect("fixture validates");
    let legacy = legacy_path_join(&chunks);
    assert!(
        require_before(
            &legacy,
            "let pause_key = pause_key_for(",
            "Self::start_inner(",
            "fixture",
        )
        .is_err(),
        "path order inverts the required order"
    );
}

#[test]
fn profile_wiring_section_survives_adversarial_split() {
    let dir = tempfile::tempdir().expect("fixture tempdir creates");
    adversarial_split_fixture(
        &dir,
        "fn root() {}\n",
        "fn capture_profile() {\n    let collection = 1;\n}\n",
        "fn write_json_report() {}\n",
    );
    let profile = split_sources::item_inner_at(dir.path(), "src/fx.rs", "fn capture_profile");
    assert!(profile.contains("let collection = 1;"));
    let chunks = split_sources::read_chunks_at(dir.path(), "src/fx.rs").expect("fixture validates");
    let legacy = legacy_path_join(&chunks);
    assert!(
        contract_section(&legacy, "fn capture_profile(", "fn write_json_report(").is_err(),
        "path order breaks the contract section"
    );
}

#[test]
fn evidence_section_survives_adversarial_split() {
    let dir = tempfile::tempdir().expect("fixture tempdir creates");
    adversarial_split_fixture(
        &dir,
        "fn root() {}\n",
        "fn evidence_for() {\n    let redacted = 1;\n}\n",
        "/// doc tail\nfn next_item() {}\n",
    );
    let evidence = split_sources::item_inner_at(dir.path(), "src/fx.rs", "fn evidence_for");
    assert!(evidence.contains("let redacted = 1;"));
    let chunks = split_sources::read_chunks_at(dir.path(), "src/fx.rs").expect("fixture validates");
    let legacy = legacy_path_join(&chunks);
    let after = legacy.split_once("fn evidence_for(").expect("start exists");
    assert!(
        after.1.find("\n/// doc tail").is_none(),
        "path order puts the section end before its start"
    );
}

#[test]
fn retain_window_survives_adversarial_split() {
    // Same-item pairs (the real retirement shape): the window is
    // order-independent, so no legacy contrast applies.
    let dir = tempfile::tempdir().expect("fixture tempdir creates");
    adversarial_split_fixture(
        &dir,
        "fn root() {}\n",
        "fn settled() {\n    settle_leader_exits_at_removal(x);\n    self.views.retain(|view| keep(view));\n}\n",
        "fn other() {}\n",
    );
    let items = split_sources::production_items_in_at(dir.path(), "src/fx.rs");
    let settled = items
        .iter()
        .find(|item| item.name == "settled")
        .expect("settled item");
    let at = settled
        .body
        .find("self.views.retain(")
        .expect("retain exists in order");
    assert!(
        settled.body[at.saturating_sub(400)..at].contains("settle_leader_exits_at_removal"),
        "the settle call precedes the retain in its own item"
    );
}

/// Split-aware form of `semantic_capture_private_test_children_are_isolated`:
/// the tail-after-declaration check runs on the root chunk (children
/// legitimately follow the declaration in joined text), while
/// reference checks keep the full ordered text.
fn semantic_capture_private_test_children_are_isolated_in(
    capture: &[split_sources::Chunk],
    tests: &str,
    validation: &str,
    owner_admission_present: bool,
) -> bool {
    if !check_canonical_per_chunk(capture)
        || !semantic_capture_private_test_child_references_are_canonical(
            SEMANTIC_CAPTURE_TESTS,
            tests,
        )
        || !semantic_capture_private_test_child_references_are_canonical(
            SEMANTIC_VALIDATION_TEST_CHILD,
            validation,
        )
    {
        return false;
    }
    let holders: Vec<&split_sources::Chunk> = capture
        .iter()
        .filter(|chunk| chunk.text.contains("\n#[cfg(test)]\nmod tests;\n"))
        .collect();
    let [holder] = holders.as_slice() else {
        return false;
    };
    // The declaration must be the last thing in the root chunk: locate
    // its line structurally (no raw cut), then require a clean block end
    // before it and nothing after it. The match is exact: a column-zero
    // `mod tests;` with a column-zero gate directly above, first
    // occurrence, newline-terminated like the file it came from.
    let holder_lines: Vec<&str> = holder.text.lines().collect();
    let mut decl_at = None;
    for (index, line) in holder_lines.iter().enumerate() {
        if *line == "mod tests;" && index > 0 && holder_lines[index - 1] == "#[cfg(test)]" {
            decl_at = Some(index);
            break;
        }
    }
    let Some(decl_at) = decl_at else {
        return false;
    };
    if decl_at + 1 == holder_lines.len() && !holder.text.ends_with('\n') {
        return false;
    }
    let production = holder_lines[..decl_at - 1].join("\n");
    let tail = holder_lines[decl_at + 1..].join("\n");
    if !production.trim_end().ends_with(['}', ';']) || !tail.trim().is_empty() {
        return false;
    }
    let Some((_, custody)) = tests.split_once("\nmod custody_chain_tests {\n") else {
        return false;
    };
    if !custody
        .split_once("\n}")
        .is_some_and(|(custody, _)| custody.contains("\n    mod semantic_validation;\n"))
        || tests.matches("mod semantic_validation;").count() != 1
    {
        return false;
    }
    !owner_admission_present
        || (validation.contains("\n#[path = \"owner_admission.rs\"]\nmod owner_admission;\n")
            && validation.matches("mod owner_admission;").count() == 1)
}

/// Split-aware form of `successor_replay_test_child_is_isolated`.
fn successor_replay_test_child_is_isolated_in(
    capture: &[split_sources::Chunk],
    tests: &str,
    validation: &str,
    owner: &str,
) -> bool {
    semantic_capture_private_test_children_are_isolated_in(capture, tests, validation, true)
        && semantic_capture_private_test_child_references_are_canonical(
            OWNER_ADMISSION_TEST_CHILD,
            owner,
        )
        && owner.contains(
            "\n#[path = \"owner_admission/successor_replay.rs\"]\nmod successor_replay;\n",
        )
        && owner.matches("mod successor_replay;").count() == 1
}

#[test]
fn semantic_isolation_tail_survives_adversarial_split() {
    let dir = tempfile::tempdir().expect("fixture tempdir creates");
    let root = dir.path().join("src/fx.rs");
    std::fs::create_dir_all(root.parent().expect("src dir")).expect("src creates");
    std::fs::write(&root, "mod part;\nfn f() {}\n#[cfg(test)]\nmod tests;\n").expect("root writes");
    let child = dir.path().join("src/fx/part.rs");
    std::fs::create_dir_all(child.parent().expect("child dir")).expect("child dir creates");
    std::fs::write(&child, "//! split-from: src/fx.rs\nfn g() {}\n").expect("child writes");
    std::fs::write(dir.path().join("src/fx/tests.rs"), "#[test]\nfn t() {}\n")
        .expect("tests child writes");
    let chunks = split_sources::read_chunks_at(dir.path(), "src/fx.rs").expect("fixture validates");
    assert!(semantic_capture_private_test_children_are_isolated_in(
        &chunks,
        "head\nmod custody_chain_tests {\n    //! filler\n    mod semantic_validation;\n    //! tail\n}\n",
        "fn v() {}\n",
        false,
    ));
    // The old defect: joined text appends the child after the
    // declaration, so a tail check on the concatenation never passes.
    let full = split_sources::join_chunk_texts(&chunks);
    let full_lines: Vec<&str> = full.lines().collect();
    let mut decl_at = None;
    for (index, line) in full_lines.iter().enumerate() {
        if *line == "mod tests;" && index > 0 && full_lines[index - 1] == "#[cfg(test)]" {
            decl_at = Some(index);
            break;
        }
    }
    let tail = full_lines[decl_at.expect("decl exists") + 1..].join("\n");
    assert!(
        !tail.trim().is_empty(),
        "joined text keeps children after the declaration"
    );
}

#[test]
fn successor_isolation_survives_adversarial_split() {
    let dir = tempfile::tempdir().expect("fixture tempdir creates");
    let root = dir.path().join("src/fx.rs");
    std::fs::create_dir_all(root.parent().expect("src dir")).expect("src creates");
    std::fs::write(&root, "mod part;\nfn f() {}\n#[cfg(test)]\nmod tests;\n").expect("root writes");
    let child = dir.path().join("src/fx/part.rs");
    std::fs::create_dir_all(child.parent().expect("child dir")).expect("child dir creates");
    std::fs::write(&child, "//! split-from: src/fx.rs\nfn g() {}\n").expect("child writes");
    std::fs::write(dir.path().join("src/fx/tests.rs"), "#[test]\nfn t() {}\n")
        .expect("tests child writes");
    let chunks = split_sources::read_chunks_at(dir.path(), "src/fx.rs").expect("fixture validates");
    assert!(successor_replay_test_child_is_isolated_in(
        &chunks,
        "head\nmod custody_chain_tests {\n    //! filler\n    mod semantic_validation;\n    //! tail\n}\n",
        "fn v() {}\n#[path = \"owner_admission.rs\"]\nmod owner_admission;\n",
        "head\n#[path = \"owner_admission/successor_replay.rs\"]\nmod successor_replay;\n",
    ));
}
