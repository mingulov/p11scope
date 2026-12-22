
/// Healthy twin of the empty-plan restore test with manifest-shaped
/// semantic slots: the restore site must shed argument-read authority
/// before flipping to Counters, keeping identities and names, and the
/// demoted plan must validate.
#[test]
fn counter_retain_restore_demotes_semantic_slots_before_policy_flip() {
    let mut engine = Engine::empty_for_test();
    engine.publish.plan = detailed_semantic_plan();
    assert!(
        engine
            .publish.plan
            .slots
            .iter()
            .any(|slot| slot.descriptor_index != 0),
        "precondition: the restore plan carries semantic slots"
    );
    let before: Vec<(u32, PinnedObjectId, u64, Vec<String>)> = engine
        .publish.plan
        .slots
        .iter()
        .map(|slot| {
            (
                slot.index,
                slot.object,
                slot.file_offset,
                slot.names.clone(),
            )
        })
        .collect();
    let budget = crate::capacity::CounterBudget::new(8192).unwrap();
    engine.restore_counters_policy_after_retain(budget).unwrap();
    assert!(
        matches!(
            engine.publish.plan.admission_policy(),
            plan::AdmissionPolicy::Counters(kept) if kept == budget
        ),
        "the retained plan is re-admitted under the unchanged start budget"
    );
    for slot in &engine.publish.plan.slots {
        assert_eq!(slot.descriptor_index, 0, "slot {} demoted", slot.index);
        assert_eq!(slot.semantics, crate::kinds::DESCRIPTORS[0]);
        assert!(
            !slot.semantic_authorized,
            "slot {} unauthorized",
            slot.index
        );
    }
    assert_eq!(
        engine.publish.plan.slots.len(),
        before.len(),
        "demotion keeps every slot"
    );
    for (slot, (index, object, offset, names)) in engine.publish.plan.slots.iter().zip(before.iter()) {
        assert_eq!(&slot.index, index);
        assert_eq!(&slot.object, object);
        assert_eq!(&slot.file_offset, offset);
        assert_eq!(&slot.names, names, "names survive for selection");
    }
    engine
        .publish.plan
        .validate_slot_index()
        .expect("a demoted plan validates under Counters");
}

/// Both counter re-admission sites funnel through the shared helper,
/// so a future site cannot forget the demote step. The start site has
/// no live-`Session` unit seam; this pins its wiring beside the
/// runtime-covered restore site.
#[test]
fn counter_readmission_sites_share_the_demote_helper() {
    let start_route =
        split_sources::item_inner("src/discovery/engine.rs", "Engine::start_session_with");
    let restore_route = split_sources::item_inner(
        "src/discovery/engine.rs",
        "Engine::restore_counters_policy_after_retain",
    );
    let owner =
        split_sources::item_inner("src/discovery/engine.rs", "PublishState::admit_counters");
    check_demote_site(owner, start_route, restore_route).unwrap();
}

/// Startup T3 twin 5 (counter neighbour): bank staging stays in the start
/// past the ready split — it is bank staging the counter session refuses
/// to run without, not per-view work — and never moves into the
/// completion. The counter start-path twins above keep their behavior.
#[test]
fn counter_staging_stays_in_start_past_the_ready_split() {
    let start = split_sources::item_inner("src/discovery/engine.rs", "Engine::start_session_with");
    let completion =
        split_sources::item_inner("src/discovery/engine.rs", "Engine::complete_initial_arming");
    check_staging_pair(start, completion).unwrap();
}

/// Adversarial split fixture: `b_part` declared before `a_part`
/// while sorting after it. Bodies must parse as Rust.
fn adversarial_split_fixture(dir: &tempfile::TempDir, root_body: &str, b_body: &str, a_body: &str) {
    let root = dir.path().join("src/fx.rs");
    std::fs::create_dir_all(root.parent().expect("src dir")).expect("src creates");
    let mut text = String::from("mod b_part;\nmod a_part;\n");
    text.push_str(root_body);
    std::fs::write(&root, text).expect("root writes");
    for (name, body) in [("b_part", b_body), ("a_part", a_body)] {
        let child = dir.path().join(format!("src/fx/{name}.rs"));
        std::fs::create_dir_all(child.parent().expect("child dir")).expect("child dir creates");
        let mut text = String::from("//! split-from: src/fx.rs\n");
        text.push_str(body);
        std::fs::write(&child, text).expect("child writes");
    }
}

/// Legacy path-ordered concatenation of chunks: root first, the rest
/// path-sorted. Demonstrates what the old ordering did.
fn legacy_path_join(chunks: &[crate::test_support::split_sources::Chunk]) -> String {
    let mut rest: Vec<_> = chunks.iter().skip(1).collect();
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
fn demote_helper_item_survives_adversarial_split() {
    let dir = tempfile::tempdir().expect("fixture tempdir creates");
    adversarial_split_fixture(
        &dir,
        "fn root() {}\n",
        "fn restore_counters_policy_after_retain() {\n    admit_counters_under_budget();\n}\n",
        "fn counter_preflight_cpus() {}\n",
    );
    let body = split_sources::item_inner_at(
        dir.path(),
        "src/fx.rs",
        "fn restore_counters_policy_after_retain",
    );
    assert!(body.contains("admit_counters_under_budget();"));
    assert!(!body.contains("counter_preflight_cpus"));
    let chunks = split_sources::read_chunks_at(dir.path(), "src/fx.rs").expect("fixture validates");
    let legacy = legacy_path_join(&chunks);
    let after = legacy
        .split_once("fn restore_counters_policy_after_retain(")
        .expect("start exists");
    assert!(
        after.1.find("fn counter_preflight_cpus(").is_none(),
        "path order puts the section end before its start"
    );
}

#[test]
fn staging_split_item_survives_adversarial_split() {
    let dir = tempfile::tempdir().expect("fixture tempdir creates");
    adversarial_split_fixture(
        &dir,
        "fn root() {}\n",
        "fn start_session_with() {\n    self.stage_counter_initial(&mut session);\n}\n",
        "fn complete_initial_arming() {}\n",
    );
    let start = split_sources::item_inner_at(dir.path(), "src/fx.rs", "fn start_session_with");
    assert!(start.contains("self.stage_counter_initial(&mut session)"));
    assert!(!start.contains("complete_initial_arming"));
    let chunks = split_sources::read_chunks_at(dir.path(), "src/fx.rs").expect("fixture validates");
    let legacy = legacy_path_join(&chunks);
    let after = legacy
        .split_once("fn start_session_with(")
        .expect("start exists");
    assert!(
        after.1.find("fn complete_initial_arming(").is_none(),
        "path order puts the section end before its start"
    );
}
