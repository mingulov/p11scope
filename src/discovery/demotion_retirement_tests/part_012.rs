
/// A mechanism past the per-module departed bound folds counted, never
/// silent: two observed children hold 257 distinct mechanisms on one
/// module, the 257th lands in the typed overflow with its calls and
/// errors preserved. Killing twin: a fold that drops overflow rows
/// without counting fails here.
#[test]
fn folded_mechanism_overflow_stays_counted_with_calls() {
    use crate::discovery::caller_registry::instance_input::{
        AdmittedInstance, AdmittedInstanceCall, InstanceKey,
    };
    use crate::semantics_edge::SemanticCall;
    use p11scope_ebpf_common::{ImageIdentity, capture};
    let mut scene = Scene::shared();
    let caller = scene.caller;
    let coordinator = &mut scene.native.scene.coordinator;
    let module_key = {
        let edge = coordinator
            .registry
            .edges_of(caller)
            .next()
            .expect("the shared scene stages one edge");
        coordinator
            .registry
            .module(edge.module)
            .expect("the edge module is retained")
            .key
            .clone()
    };
    let image = ImageIdentity {
        task_cookie: 41,
        exec_id: 1,
    };
    let key1 = InstanceKey::scripted(
        scene.native.domain,
        image,
        crate::discovery::instances::InstanceId::from_raw(3),
        module_key.clone(),
    );
    let key2 = InstanceKey::scripted(
        scene.native.domain,
        image,
        crate::discovery::instances::InstanceId::from_raw(4),
        module_key,
    );
    coordinator
        .registry_mut()
        .note_instance(AdmittedInstance::scripted(key1.clone(), caller));
    coordinator
        .registry_mut()
        .note_instance(AdmittedInstance::scripted(key2.clone(), caller));
    coordinator.commit_batch(false).unwrap();
    // 256 distinct mechanisms on the first child (fills the per-module
    // departed bound exactly), one more distinct mechanism on the second.
    for i in 0..256u64 {
        let call = SemanticCall {
            function: "C_SignInit".into(),
            session: 1000 + i,
            mechanism: 0x1000 + i,
            capture: capture::MECHANISM_VALUE | capture::OUTPUT_NON_NULL,
            ts_ns: 300 + i,
            ..SemanticCall::default()
        };
        coordinator
            .registry_mut()
            .observe_instance_semantic(AdmittedInstanceCall::scripted(
                key1.clone(),
                caller,
                1 + i,
                call,
            ));
    }
    // The second child's single mechanism also completes one call
    // with an error, so the overflowed row carries nonzero errors and
    // the errors counter below is non-vacuous.
    let extra = SemanticCall {
        function: "C_SignInit".into(),
        session: 2000,
        mechanism: 0x2000,
        capture: capture::MECHANISM_VALUE | capture::OUTPUT_NON_NULL,
        ts_ns: 1000,
        ..SemanticCall::default()
    };
    coordinator
        .registry_mut()
        .observe_instance_semantic(AdmittedInstanceCall::scripted(
            key2.clone(),
            caller,
            1,
            extra,
        ));
    let mut failing = SemanticCall {
        function: "C_Sign".into(),
        session: 2000,
        capture: capture::MECHANISM_NONE | capture::OUTPUT_NON_NULL,
        ts_ns: 1010,
        ..SemanticCall::default()
    };
    failing.rv = pkcs11_types::CkRv::GENERAL_ERROR.0;
    coordinator
        .registry_mut()
        .observe_instance_semantic(AdmittedInstanceCall::scripted(
            key2.clone(),
            caller,
            2,
            failing,
        ));
    coordinator.commit_batch(false).unwrap();
    scene.native.scene.source.kill(7);
    scene.native.scene.coordinator.observe_empty_pass(
        &mut UnavailableImageGuard,
        &mut scene.native.cookies,
        "test overflow exit",
        2000,
    );
    scene.native.scene.coordinator.commit_batch(false).unwrap();
    scene
        .native
        .scene
        .coordinator
        .note_rendered_callers(&[caller]);
    assert_eq!(
        scene
            .native
            .scene
            .coordinator
            .retire_rendered_callers(2001, None)
            .retired,
        1,
        "the proven-exited caller with overflow children retires"
    );
    let folded = crate::inventory::render_json(&scene.native.scene.coordinator, "test", 0, 2001, 2);
    let module = folded["modules"]
        .as_array()
        .expect("modules array")
        .iter()
        .find(|module| {
            module["paths"].as_array().is_some_and(|paths| {
                paths
                    .iter()
                    .any(|path| path.as_str().is_some_and(|path| path.ends_with("a.so")))
            })
        })
        .expect("the provider module renders")
        .clone();
    let departed = &module["departed_use"];
    let mechanisms = departed["mechanisms"]
        .as_array()
        .expect("the folded aggregate holds mechanism rows");
    assert_eq!(
        mechanisms.len(),
        256,
        "the per-module bound retains 256 rows"
    );
    assert_eq!(
        departed["mechanisms_overflow"]["mechs"], 1,
        "the 257th mechanism lands in the typed overflow"
    );
    // Exact overflowed row: the second child's Init plus its one
    // failing completion. Registration order folds the first child
    // first, so the second child's row is deterministically the one
    // past the bound.
    assert_eq!(
        departed["mechanisms_overflow"]["calls"], 2,
        "the overflow preserves its calls"
    );
    assert_eq!(
        departed["mechanisms_overflow"]["errors"], 1,
        "the overflow preserves its errors"
    );
    // Exact label table: the edge's withheld label plus both observed
    // children, from the same rows that held the mechanisms.
    let mut labels: Vec<(&str, u64)> = departed["semantics"]["labels"]
        .as_object()
        .expect("label distribution")
        .iter()
        .map(|(label, count)| (label.as_str(), count.as_u64().expect("label count")))
        .collect();
    labels.sort_unstable();
    assert_eq!(
        labels,
        [
            ("observed", 2),
            (
                "unknown (per-edge summary withheld; see semantic children)",
                1
            ),
        ],
        "both observed children fold their labels"
    );
    assert_eq!(
        folded["budgets"]["semantic_state"]["unknown_edges"], 2,
        "the withheld edges count unknown"
    );
    assert_eq!(
        folded["budgets"]["instance_semantic_state"]["unknown_edges"], 0,
        "the observed children count known"
    );
}

/// A caller that owns instances defers its fold while a staged
/// disposal drains: retire keeps the row carried under a counted gap
/// (its instance folds would mutate the fallback under budgeted
/// cursors), and folds it after the disposal completes.
#[test]
fn retire_defers_callers_with_instances_while_disposal_pending() {
    use crate::discovery::caller_registry::instance_input::{AdmittedInstance, InstanceKey};
    use p11scope_ebpf_common::ImageIdentity;
    let mut scene = Scene::shared();
    let caller = scene.caller;
    let module_key = {
        let coordinator = &scene.native.scene.coordinator;
        let edge = coordinator
            .registry()
            .edges_of(caller)
            .next()
            .expect("the shared scene stages one edge");
        coordinator
            .registry()
            .module(edge.module)
            .expect("the edge module is retained")
            .key
            .clone()
    };
    let key = InstanceKey::scripted(
        scene.native.domain,
        ImageIdentity {
            task_cookie: 41,
            exec_id: 1,
        },
        crate::discovery::instances::InstanceId::from_raw(3),
        module_key,
    );
    scene
        .native
        .scene
        .coordinator
        .registry_mut()
        .note_instance(AdmittedInstance::scripted(key, caller));
    scene.native.scene.coordinator.commit_batch(false).unwrap();
    scene.native.scene.source.kill(7);
    scene.native.scene.coordinator.observe_empty_pass(
        &mut UnavailableImageGuard,
        &mut scene.native.cookies,
        "test instance exit",
        1000,
    );
    scene.native.scene.coordinator.commit_batch(false).unwrap();
    // The instance's feed (empty S1Only) holds a disposal: start it
    // and retire before polling, so the veto sees it pending.
    scene.native.scene.coordinator.start_staged_disposal();
    assert!(
        scene
            .native
            .scene
            .coordinator
            .registry()
            .staged_disposal_pending(),
        "the disposal pends before its first poll"
    );
    scene
        .native
        .scene
        .coordinator
        .note_rendered_callers(&[caller]);
    assert_eq!(
        scene
            .native
            .scene
            .coordinator
            .retire_rendered_callers(1001, None)
            .retired,
        0,
        "the owning caller defers while the disposal pends"
    );
    let deferred = scene
        .native
        .scene
        .coordinator
        .registry()
        .staged_scope_gaps_for_test()
        .into_iter()
        .filter(|(subject, _)| subject == "fold deferred: staged disposal in flight")
        .count();
    assert_eq!(deferred, 1, "the deferred caller counts its gap");
    assert!(
        scene
            .native
            .scene
            .coordinator
            .adapter
            .record(caller)
            .is_some(),
        "the deferred row keeps its facts"
    );
    loop {
        let (done, _) = scene.native.scene.coordinator.poll_staged_disposal(64);
        if done {
            break;
        }
    }
    assert!(
        !scene
            .native
            .scene
            .coordinator
            .registry()
            .staged_disposal_pending(),
        "the disposal completes"
    );
    scene
        .native
        .scene
        .coordinator
        .note_rendered_callers(&[caller]);
    assert_eq!(
        scene
            .native
            .scene
            .coordinator
            .retire_rendered_callers(1002, None)
            .retired,
        1,
        "the deferred caller folds after the disposal"
    );
}

/// A folded instance keeps its join keys in its module's departed
/// aggregate: the instance label still resolves to its caller after
/// the row leaves `instances[]`, with drops counted.
#[test]
fn demotion_retirement_round5_folded_instances_keep_their_join_keys() {
    use crate::discovery::caller_registry::instance_input::{AdmittedInstance, InstanceKey};
    use p11scope_ebpf_common::ImageIdentity;
    let mut scene = Scene::shared();
    let caller = scene.caller;
    let coordinator = &mut scene.native.scene.coordinator;
    let module_key = {
        let edge = coordinator
            .registry
            .edges_of(caller)
            .next()
            .expect("the shared scene stages one edge");
        coordinator
            .registry
            .module(edge.module)
            .expect("the edge module is retained")
            .key
            .clone()
    };
    let key = InstanceKey::scripted(
        scene.native.domain,
        ImageIdentity {
            task_cookie: 41,
            exec_id: 1,
        },
        crate::discovery::instances::InstanceId::from_raw(3),
        module_key,
    );
    coordinator
        .registry_mut()
        .note_instance(AdmittedInstance::scripted(key.clone(), caller));
    coordinator.commit_batch(false).unwrap();
    scene.native.scene.source.kill(7);
    scene.native.scene.coordinator.observe_empty_pass(
        &mut UnavailableImageGuard,
        &mut scene.native.cookies,
        "test instance exit",
        1000,
    );
    scene.native.scene.coordinator.commit_batch(false).unwrap();
    let coordinator = &scene.native.scene.coordinator;
    let retired = crate::inventory::render_json(coordinator, "test", 0, 1000, 1);
    let instance = retired["instances"]
        .as_array()
        .expect("instances array")
        .iter()
        .find(|row| row["caller"] == caller.label())
        .expect("the retired instance still renders before the fold")
        .clone();
    let label = instance["id"].as_str().expect("instance label").to_string();
    scene
        .native
        .scene
        .coordinator
        .note_rendered_callers(&[caller]);
    assert_eq!(
        scene
            .native
            .scene
            .coordinator
            .retire_rendered_callers(1001, None)
            .retired,
        1,
        "the proven-exited caller with an instance retires"
    );
    let coordinator = &scene.native.scene.coordinator;
    let folded = crate::inventory::render_json(coordinator, "test", 0, 1001, 2);
    assert!(
        folded["instances"]
            .as_array()
            .expect("instances array")
            .is_empty(),
        "no instance row survives the fold"
    );
    let module = folded["modules"]
        .as_array()
        .expect("modules array")
        .iter()
        .find(|module| {
            module["paths"].as_array().is_some_and(|paths| {
                paths
                    .iter()
                    .any(|path| path.as_str().is_some_and(|path| path.ends_with("a.so")))
            })
        })
        .expect("the provider module renders")
        .clone();
    let departed = &module["departed_use"];
    assert_eq!(
        departed["folded_instances"],
        serde_json::json!([{"id": label, "caller": caller.label()}]),
        "the folded instance keeps its join keys"
    );
    assert_eq!(departed["folded_instances_dropped"], 0);
    assert_eq!(departed["folded_instances_saturated"], false);
}

/// Past the per-module folded-instance bound the aggregate saturates
/// honestly: first rows named, the rest counted as dropped.
#[test]
fn demotion_retirement_round5_folded_instances_saturate_past_the_bound() {
    use crate::discovery::caller_registry::instance_input::RegistryInstanceId;
    use crate::discovery::caller_registry::{CallerId, MAX_FOLDED_INSTANCES_PER_MODULE};
    let mut scene = Scene::shared();
    let caller = scene.caller;
    let module = {
        let coordinator = &scene.native.scene.coordinator;
        coordinator
            .registry
            .edges_of(caller)
            .next()
            .expect("the shared scene stages one edge")
            .module
    };
    let coordinator = &mut scene.native.scene.coordinator;
    for raw in 0..=MAX_FOLDED_INSTANCES_PER_MODULE as u32 {
        coordinator.registry_mut().insert_folded_instance(
            module,
            RegistryInstanceId::from_raw(raw),
            CallerId(raw),
        );
    }
    let coordinator = &scene.native.scene.coordinator;
    let rendered = crate::inventory::render_json(coordinator, "test", 0, 1000, 1);
    let module = rendered["modules"]
        .as_array()
        .expect("modules array")
        .iter()
        .find(|module| {
            module["paths"].as_array().is_some_and(|paths| {
                paths
                    .iter()
                    .any(|path| path.as_str().is_some_and(|path| path.ends_with("a.so")))
            })
        })
        .expect("the provider module renders")
        .clone();
    let departed = &module["departed_use"];
    assert_eq!(
        departed["folded_instances"]
            .as_array()
            .expect("folded rows")
            .len(),
        MAX_FOLDED_INSTANCES_PER_MODULE
    );
    assert_eq!(departed["folded_instances_saturated"], true);
    assert_eq!(departed["folded_instances_dropped"], 1);
}

/// Five providers each under the per-module folded-instance bound
/// still hit the run-wide bound: 16,384 rows retained, the rest
/// counted on the provider that overflowed, and the next new row
/// raises its own provider's drop/saturation fields.
#[test]
fn demotion_retirement_round5_folded_instances_saturate_run_wide_across_providers() {
    use crate::discovery::caller_registry::instance_input::RegistryInstanceId;
    use crate::discovery::caller_registry::{
        CallerId, CallerRegistry, MAX_FOLDED_INSTANCES_GLOBAL, MAX_FOLDED_INSTANCES_PER_MODULE,
        ModuleKey, RegistryLimits,
    };
    const PER_MODULE: usize = 3500;
    const {
        assert!(PER_MODULE < MAX_FOLDED_INSTANCES_PER_MODULE);
        assert!(5 * PER_MODULE > MAX_FOLDED_INSTANCES_GLOBAL);
    }
    let mut registry = CallerRegistry::new(RegistryLimits::default_limits());
    let caller = CallerId(7);
    let mut modules = Vec::new();
    for index in 0..5u32 {
        let key = ModuleKey::physical(
            8,
            1,
            100 + u64::from(index),
            None,
            &format!("/lib/p{index}.so"),
        );
        modules.push(registry.scripted_module_edge(key, caller));
    }
    for (module_index, module) in modules.iter().enumerate() {
        for row in 0..PER_MODULE as u32 {
            let id = RegistryInstanceId::from_raw(module_index as u32 * 10_000 + row);
            registry.insert_folded_instance(*module, id, CallerId(row));
        }
    }
    let retained: usize = modules
        .iter()
        .map(|module| {
            registry
                .module(*module)
                .expect("scripted module retained")
                .departed_use
                .as_ref()
                .expect("folded module has departed use")
                .folded_instances
                .len()
        })
        .sum();
    assert_eq!(retained, MAX_FOLDED_INSTANCES_GLOBAL);
    for (index, module) in modules.iter().enumerate() {
        let departed = registry
            .module(*module)
            .expect("scripted module retained")
            .departed_use
            .as_ref()
            .expect("folded module has departed use");
        if index < 4 {
            assert_eq!(departed.folded_instances.len(), PER_MODULE);
            assert_eq!(departed.folded_instances_dropped, 0);
            assert!(!departed.folded_instances_saturated);
        } else {
            let expected = MAX_FOLDED_INSTANCES_GLOBAL - 4 * PER_MODULE;
            assert_eq!(departed.folded_instances.len(), expected);
            assert_eq!(
                departed.folded_instances_dropped,
                (PER_MODULE - expected) as u64
            );
            assert!(departed.folded_instances_saturated);
        }
    }
    registry.insert_folded_instance(
        modules[0],
        RegistryInstanceId::from_raw(90_000),
        CallerId(99),
    );
    let retained_after: usize = modules
        .iter()
        .map(|module| {
            registry
                .module(*module)
                .expect("scripted module retained")
                .departed_use
                .as_ref()
                .expect("folded module has departed use")
                .folded_instances
                .len()
        })
        .sum();
    assert_eq!(retained_after, MAX_FOLDED_INSTANCES_GLOBAL);
    let first = registry
        .module(modules[0])
        .expect("scripted module retained")
        .departed_use
        .as_ref()
        .expect("folded module has departed use");
    assert_eq!(first.folded_instances_dropped, 1);
    assert!(first.folded_instances_saturated);
}

/// Item 1: an exec-retired caller with calls folds exactly, and live
/// operations still open at the fold end unknown with explicit
/// accounting — never silently completed, never silently dropped.
#[test]
fn demotion_retirement_round5_exec_retired_live_operations_settle_at_fold() {
    use crate::semantics_edge::SemanticCall;
    use p11scope_ebpf_common::capture;
    let mut scene = Scene::shared();
    let old = scene.caller;
    let coordinator = &mut scene.native.scene.coordinator;
    let module_key = {
        let edge = coordinator
            .registry
            .edges_of(old)
            .next()
            .expect("the shared scene stages one edge");
        coordinator
            .registry
            .module(edge.module)
            .expect("the edge module is retained")
            .key
            .clone()
    };
    coordinator.registry_mut().observe_semantic(
        old,
        &module_key,
        SemanticCall {
            function: "C_SignInit".into(),
            session: 7,
            mechanism: 0x0d,
            capture: capture::MECHANISM_VALUE | capture::OUTPUT_NON_NULL,
            ts_ns: 300,
            ..SemanticCall::default()
        },
    );
    coordinator.registry_mut().observe_semantic(
        old,
        &module_key,
        SemanticCall {
            function: "C_Sign".into(),
            session: 7,
            capture: capture::MECHANISM_NONE | capture::OUTPUT_NON_NULL,
            ts_ns: 310,
            ..SemanticCall::default()
        },
    );
    // Still open when the image execs away: no completion can follow.
    coordinator.registry_mut().observe_semantic(
        old,
        &module_key,
        SemanticCall {
            function: "C_DigestInit".into(),
            session: 9,
            mechanism: 0x250,
            capture: capture::MECHANISM_VALUE | capture::OUTPUT_NON_NULL,
            ts_ns: 320,
            ..SemanticCall::default()
        },
    );
    coordinator.commit_batch(false).unwrap();
    let live = crate::inventory::render_json(coordinator, "test", 0, 400, 1);
    let live_edge = live["edges"]
        .as_array()
        .expect("edges array")
        .iter()
        .find(|edge| edge["caller"] == old.label())
        .expect("the live edge renders")
        .clone();
    assert_eq!(
        live_edge["operations"]["active"]
            .as_array()
            .expect("active machines")
            .len(),
        1,
        "one operation is still open before the exec"
    );
    let events = scene
        .native
        .scene
        .coordinator
        .adapter
        .exec_transition_scoped(old, 500);
    scene
        .native
        .scene
        .coordinator
        .apply_reconcile_events(&events, 500);
    scene.native.scene.coordinator.commit_batch(false).unwrap();
    let coordinator = &scene.native.scene.coordinator;
    let retired = crate::inventory::render_json(coordinator, "test", 0, 500, 2);
    let edge = retired["edges"]
        .as_array()
        .expect("edges array")
        .iter()
        .find(|edge| edge["caller"] == old.label())
        .expect("the exec-retired edge still renders before the fold")
        .clone();
    let live_at_fold: u64 = edge["operations"]["active"]
        .as_array()
        .expect("active machines")
        .iter()
        .map(|machine| machine["count"].as_u64().expect("machine count"))
        .sum();
    scene.native.scene.coordinator.note_rendered_callers(&[old]);
    assert_eq!(
        scene
            .native
            .scene
            .coordinator
            .retire_rendered_callers(501, None)
            .retired,
        1,
        "the proven exec-retired caller with calls retires"
    );
    // ScopedDenied admits no successor (the next catalog admits the
    // pid afresh); the fold only needs the retired old caller.
    let coordinator = &scene.native.scene.coordinator;
    assert!(
        coordinator.adapter.live_id(7).is_none(),
        "no successor in the scoped-denied scope"
    );
    let folded = crate::inventory::render_json(coordinator, "test", 0, 501, 3);
    assert_eq!(folded["budgets"]["callers"]["retired"], 1);
    assert_eq!(folded["budgets"]["callers"]["retired_with_calls"], 1);
    let module = folded["modules"]
        .as_array()
        .expect("modules array")
        .iter()
        .find(|module| {
            module["paths"].as_array().is_some_and(|paths| {
                paths
                    .iter()
                    .any(|path| path.as_str().is_some_and(|path| path.ends_with("a.so")))
            })
        })
        .expect("the provider module renders")
        .clone();
    let departed = &module["departed_use"];
    assert_eq!(departed["callers"], 1);
    assert_eq!(departed["edges"], 1);
    // Exactly the machines still open at the fold end unknown there;
    // their category/state distribution is preserved, not dropped.
    assert_eq!(departed["operations"]["settled_machines"], live_at_fold);
    assert_eq!(
        departed["operations"]["unknown"].as_u64().expect("unknown"),
        edge["operations"]["unknown"].as_u64().expect("unknown") + live_at_fold,
    );
    let mut settled: Vec<(String, String, u64)> = departed["operations"]["settled_active"]
        .as_array()
        .expect("settled array")
        .iter()
        .map(|machine| {
            (
                machine["category"].as_str().expect("category").to_string(),
                machine["state"].as_str().expect("state").to_string(),
                machine["count"].as_u64().expect("count"),
            )
        })
        .collect();
    settled.sort();
    let mut open: Vec<(String, String, u64)> = edge["operations"]["active"]
        .as_array()
        .expect("active array")
        .iter()
        .map(|machine| {
            (
                machine["category"].as_str().expect("category").to_string(),
                machine["state"].as_str().expect("state").to_string(),
                machine["count"].as_u64().expect("count"),
            )
        })
        .collect();
    open.sort();
    assert_eq!(settled, open);
    for key in [
        "calls",
        "started",
        "completed",
        "cancelled",
        "failed",
        "orphans",
        "dropped",
        "last_seen_ns",
    ] {
        assert_eq!(
            departed["operations"][key], edge["operations"][key],
            "operations {key}"
        );
    }
}

/// Item 1: the `-v` memory line attributes the departed aggregate to
/// its own rows, so folded state never reads as unattributed growth.
#[test]
fn demotion_retirement_round5_folded_state_has_memory_rows() {
    let mut scene = Scene::shared();
    let caller = scene.caller;
    scene.native.scene.source.kill(7);
    scene.native.scene.coordinator.observe_empty_pass(
        &mut UnavailableImageGuard,
        &mut scene.native.cookies,
        "test memory exit",
        1000,
    );
    scene.native.scene.coordinator.commit_batch(false).unwrap();
    scene
        .native
        .scene
        .coordinator
        .note_rendered_callers(&[caller]);
    assert_eq!(
        scene
            .native
            .scene
            .coordinator
            .retire_rendered_callers(1001, None)
            .retired,
        1,
        "the proven-exited caller retires"
    );
    let lens = scene.native.scene.coordinator.registry.memory_lens();
    assert_eq!(
        lens.departed_identities.len, 2,
        "the caller is named under both modules it touched"
    );
    assert!(
        lens.departed_identities.bytes > 0,
        "the identity row estimates bytes"
    );
    assert_eq!(
        lens.departed_mechs.len, 0,
        "no mechanism rows folded without claims"
    );
}
