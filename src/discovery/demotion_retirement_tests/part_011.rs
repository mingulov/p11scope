
/// Item 1: a folded load lifetime survives in the departed aggregate:
/// the instance row's state and reason, its API returns, and its S1
/// rows fold exactly, including a lossy history.
#[test]
fn demotion_retirement_round5_folded_instances_stay_exact() {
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
    let facts = |function: &str, ts_ns: u64| SemanticCall {
        function: function.into(),
        session: 7,
        mechanism: 0x40,
        capture: capture::MECHANISM_VALUE | capture::OUTPUT_NON_NULL,
        ts_ns,
        ..SemanticCall::default()
    };
    coordinator
        .registry_mut()
        .observe_instance_semantic(AdmittedInstanceCall::scripted(
            key.clone(),
            caller,
            1,
            facts("C_SignInit", 300),
        ));
    coordinator
        .registry_mut()
        .observe_instance_semantic(AdmittedInstanceCall::scripted(
            key.clone(),
            caller,
            2,
            facts("C_Sign", 310),
        ));
    coordinator.commit_batch(false).unwrap();
    // One more call under an unproven mapping: the history goes lossy
    // with its reason kept.
    coordinator.registry_mut().note_member_unscanned(caller);
    coordinator.commit_batch(false).unwrap();
    coordinator
        .registry_mut()
        .observe_instance_semantic(AdmittedInstanceCall::scripted(
            key.clone(),
            caller,
            3,
            facts("C_Sign", 320),
        ));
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
    assert_eq!(instance["state"], "retired");
    let child = retired["semantic_edges"]
        .as_array()
        .expect("semantic edges array")
        .iter()
        .find(|row| row["caller"] == caller.label())
        .expect("the retired semantic row still renders before the fold")
        .clone();
    assert_eq!(child["api_returns"]["count"], 3);
    assert!(child["coverage"]["lossy"].as_bool().expect("lossy"));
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
    assert!(
        coordinator
            .registry
            .instances()
            .all(|row| row.caller != caller),
        "the folded instance leaves the registry"
    );
    let folded = crate::inventory::render_json(coordinator, "test", 0, 1001, 2);
    assert!(
        folded["instances"]
            .as_array()
            .expect("instances array")
            .is_empty(),
        "no instance row survives the fold"
    );
    assert!(
        folded["semantic_edges"]
            .as_array()
            .expect("semantic edges array")
            .is_empty(),
        "no semantic row survives the fold"
    );
    assert_eq!(folded["budgets"]["instances"]["folded"], 1);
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
    let folded_instances = &departed["instances"];
    assert_eq!(folded_instances["folded"], 1);
    assert_eq!(folded_instances["retired"], 1);
    assert_eq!(folded_instances["observed"], 0);
    assert_eq!(folded_instances["uncertain"], 0);
    assert_eq!(folded_instances["settled_live"], 0);
    let reason = instance["reason"].as_str().expect("instance reason");
    assert_eq!(folded_instances["reasons"][reason], 1);
    assert_eq!(folded_instances["first_min_ns"], instance["first_seen_ns"]);
    assert_eq!(folded_instances["last_max_ns"], instance["last_seen_ns"]);
    assert_eq!(
        folded_instances["api_returns"],
        child["api_returns"]["count"]
    );
    assert_eq!(
        folded_instances["api_returns_saturated_rows"],
        u64::from(
            child["api_returns"]["saturated"]
                .as_bool()
                .expect("saturated")
        ),
    );
    assert_eq!(
        folded_instances["historical_only_returns"],
        child["api_returns"]["historical_only_returns"]
    );
    assert_eq!(
        folded_instances["lossy_rows"],
        u64::from(child["coverage"]["lossy"].as_bool().expect("lossy")),
    );
    for reason in child["coverage"]["reasons"]
        .as_array()
        .expect("loss reasons")
    {
        let reason = reason.as_str().expect("reason code");
        assert_eq!(
            folded_instances["loss_reasons"][reason], 1,
            "loss reason {reason}"
        );
    }
    // The instance's own S1 rows fold through the same aggregate as
    // the edge's: mechanisms identical, operations identical.
    assert_eq!(departed["mechanisms"], child["mechanisms"]);
    let operations = child["operations"].as_object().expect("operations");
    for (key, value) in operations {
        if key == "active" {
            continue;
        }
        assert_eq!(
            departed["operations"][key.as_str()],
            *value,
            "instance operations {key}"
        );
    }
    assert_eq!(departed["operations"]["settled_machines"], 0);
    assert_eq!(departed["operations"]["settled_pending"], 0);
    assert_eq!(departed["operations"]["settled_detached"], 0);
    assert_eq!(departed["operations"]["settled_open"], 0);
}

/// A withheld edge with observed instance children folds observed:
/// the ledger shape (per-edge feed never materialized, S1 instance
/// reducers hold the calls). Live the edge reads withheld naming its
/// children while the child reads observed; folded the aggregate
/// records observed labels with the observed mechanisms from the same
/// instance source, plus entries and API returns. Killing twin: without
/// the instance-label fold the labels stay withheld-only and this fails.
#[test]
fn folded_withheld_edge_with_observed_children_records_observed() {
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
    let facts = |function: &str, ts_ns: u64| SemanticCall {
        function: function.into(),
        session: 7,
        mechanism: 0x40,
        capture: capture::MECHANISM_VALUE | capture::OUTPUT_NON_NULL,
        ts_ns,
        ..SemanticCall::default()
    };
    coordinator
        .registry_mut()
        .observe_instance_semantic(AdmittedInstanceCall::scripted(
            key.clone(),
            caller,
            1,
            facts("C_SignInit", 300),
        ));
    coordinator
        .registry_mut()
        .observe_instance_semantic(AdmittedInstanceCall::scripted(
            key.clone(),
            caller,
            2,
            facts("C_Sign", 310),
        ));
    coordinator.commit_batch(false).unwrap();
    // Live: the per-edge feed never materialized, so the edge names its
    // claimed children while the child itself reads observed.
    let live = crate::inventory::render_json(coordinator, "test", 0, 500, 1);
    let live_edge = live["edges"]
        .as_array()
        .expect("edges array")
        .iter()
        .find(|edge| edge["caller"] == caller.label())
        .expect("the live edge renders")
        .clone();
    assert_eq!(
        live_edge["semantics"], "unknown (per-edge summary withheld; see semantic children)",
        "the live edge names its claimed children"
    );
    let live_child = live["semantic_edges"]
        .as_array()
        .expect("semantic edges array")
        .iter()
        .find(|row| row["caller"] == caller.label())
        .expect("the live semantic row renders")
        .clone();
    assert_eq!(
        live_child["semantics"], "observed",
        "the live child reads observed"
    );
    assert!(
        live_child["mechanisms"]
            .as_array()
            .is_some_and(|mechs| !mechs.is_empty()),
        "the live child holds mechanism rows"
    );
    // Exit, retire, forced fold.
    scene.native.scene.source.kill(7);
    scene.native.scene.coordinator.observe_empty_pass(
        &mut UnavailableImageGuard,
        &mut scene.native.cookies,
        "test ledger exit",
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
        "the proven-exited caller with an observed child retires"
    );
    let folded = crate::inventory::render_json(&scene.native.scene.coordinator, "test", 0, 1001, 2);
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
    assert!(!mechanisms.is_empty(), "the folded aggregate is populated");
    let calls: u64 = mechanisms
        .iter()
        .map(|mech| mech["calls"].as_u64().unwrap_or(0))
        .sum();
    assert!(calls > 0, "the folded aggregate records mechanism calls");
    let ok = mechanisms.iter().any(|mech| {
        mech["evidence"]["returns"]
            .as_array()
            .is_some_and(|returns| returns.iter().any(|ret| ret["rv"].as_u64() == Some(0)))
    });
    assert!(ok, "the folded aggregate records a CKR_OK API result");
    // Exact label table: the edge's own withheld label plus the
    // instance child's observed label, from the same rows live showed.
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
            ("observed", 1),
            (
                "unknown (per-edge summary withheld; see semantic children)",
                1
            ),
        ],
        "the folded aggregate records observed semantics"
    );
    assert!(
        departed["entries"]["count"].as_u64().unwrap_or(0) > 0,
        "the folded aggregate records entries"
    );
    assert!(
        departed["instances"]["api_returns"].as_u64().unwrap_or(0) > 0,
        "the folded aggregate records API returns"
    );
    // Unknown census from the same folded labels: the withheld edge
    // counts once (plus the scene's quiet second edge), the observed
    // child counts zero.
    assert_eq!(
        folded["budgets"]["semantic_state"]["unknown_edges"], 2,
        "the withheld edges count unknown"
    );
    assert_eq!(
        folded["budgets"]["instance_semantic_state"]["unknown_edges"], 0,
        "the observed child counts known"
    );
}

/// An instance that never observed a call folds its no-call label:
/// the aggregate records the unknown row it showed live, never
/// silence. Killing twin: without the instance-label fold the labels
/// hold only the edge row and this fails.
#[test]
fn folded_call_less_instance_records_its_unknown_label() {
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
        .note_instance(AdmittedInstance::scripted(key, caller));
    coordinator.commit_batch(false).unwrap();
    let live = crate::inventory::render_json(coordinator, "test", 0, 500, 1);
    let live_child = live["semantic_edges"]
        .as_array()
        .expect("semantic edges array")
        .iter()
        .find(|row| row["caller"] == caller.label())
        .expect("the live semantic row renders")
        .clone();
    assert_eq!(
        live_child["semantics"], "unknown (no calls observed)",
        "the live child reads no-call unknown"
    );
    scene.native.scene.source.kill(7);
    scene.native.scene.coordinator.observe_empty_pass(
        &mut UnavailableImageGuard,
        &mut scene.native.cookies,
        "test call-less exit",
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
        "the proven-exited caller with a call-less child retires"
    );
    let folded = crate::inventory::render_json(&scene.native.scene.coordinator, "test", 0, 1001, 2);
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
    // Exact label table: the childless edge reads plain withheld while
    // the call-less child folds its own no-call label.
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
            ("unknown (no calls observed)", 1),
            ("unknown (semantic capture withheld)", 1),
        ],
        "the folded aggregate records the call-less label"
    );
    assert_eq!(
        folded["budgets"]["semantic_state"]["unknown_edges"], 2,
        "both quiet edges count unknown"
    );
    assert_eq!(
        folded["budgets"]["instance_semantic_state"]["unknown_edges"], 1,
        "the call-less child counts unknown"
    );
}

/// An instance whose only call arrived under an unproven mapping folds
/// the no-evidence label, not the no-call label: the aggregate records
/// that a return was observed but established no claim. Killing twin
/// for the helper's `api_returns` arm: passing `None` instead folds
/// "unknown (no calls observed)" and this fails.
#[test]
fn folded_no_evidence_instance_records_no_operation_evidence() {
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
    // The mapping goes unproven before the first call, so the call
    // counts its return but reduces nothing: historical-only.
    coordinator.registry_mut().note_member_unscanned(caller);
    coordinator.commit_batch(false).unwrap();
    let call = SemanticCall {
        function: "C_SignInit".into(),
        session: 7,
        mechanism: 0x40,
        capture: capture::MECHANISM_VALUE | capture::OUTPUT_NON_NULL,
        ts_ns: 300,
        ..SemanticCall::default()
    };
    coordinator
        .registry_mut()
        .observe_instance_semantic(AdmittedInstanceCall::scripted(key, caller, 1, call));
    coordinator.commit_batch(false).unwrap();
    let live = crate::inventory::render_json(coordinator, "test", 0, 500, 1);
    let live_child = live["semantic_edges"]
        .as_array()
        .expect("semantic edges array")
        .iter()
        .find(|row| row["caller"] == caller.label())
        .expect("the live semantic row renders")
        .clone();
    assert_eq!(
        live_child["semantics"], "unknown (no operation evidence)",
        "the live child reads no-evidence unknown"
    );
    assert_eq!(
        live_child["api_returns"]["count"], 1,
        "the return was observed"
    );
    assert!(
        coordinator
            .registry
            .instance_semantic_edges()
            .any(|row| row.caller == caller && row.semantics.is_none()),
        "no reducer materialized for the historical call"
    );
    scene.native.scene.source.kill(7);
    scene.native.scene.coordinator.observe_empty_pass(
        &mut UnavailableImageGuard,
        &mut scene.native.cookies,
        "test no-evidence exit",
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
        "the proven-exited caller with a no-evidence child retires"
    );
    let folded = crate::inventory::render_json(&scene.native.scene.coordinator, "test", 0, 1001, 2);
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
            ("unknown (no operation evidence)", 1),
            ("unknown (semantic capture withheld)", 1),
        ],
        "the folded aggregate records the no-evidence label"
    );
    assert_eq!(departed["instances"]["api_returns"], 1);
    assert_eq!(departed["instances"]["lossy_rows"], 1);
    assert_eq!(
        departed["instances"]["loss_reasons"]["semantic_loss"], 1,
        "the historical path names its reason"
    );
    assert_eq!(
        folded["budgets"]["instance_semantic_state"]["unknown_edges"], 1,
        "the no-evidence child counts unknown"
    );
}

/// An instance whose reducer materialized but established no claim
/// folds its unknown label, never observed: the aggregate records
/// what the live row read. Killing twin for the helper's
/// materialized arm: mapping every `Some` reducer to observed fails
/// here.
#[test]
fn folded_claim_less_reducer_records_no_operation_evidence() {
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
    // An orphan completion: attributable and authorized, so the
    // reducer materializes, but with no operation to join it
    // establishes no claim.
    let orphan = SemanticCall {
        function: "C_Sign".into(),
        session: 9,
        capture: capture::MECHANISM_NONE | capture::OUTPUT_NON_NULL,
        ts_ns: 300,
        ..SemanticCall::default()
    };
    coordinator
        .registry_mut()
        .observe_instance_semantic(AdmittedInstanceCall::scripted(key, caller, 1, orphan));
    coordinator.commit_batch(false).unwrap();
    let live = crate::inventory::render_json(coordinator, "test", 0, 500, 1);
    let live_child = live["semantic_edges"]
        .as_array()
        .expect("semantic edges array")
        .iter()
        .find(|row| row["caller"] == caller.label())
        .expect("the live semantic row renders")
        .clone();
    assert_eq!(
        live_child["semantics"], "unknown (no operation evidence)",
        "the live child reads no-evidence unknown"
    );
    assert!(
        live_child["operations"].is_null(),
        "the live child holds no operation claims"
    );
    assert!(
        coordinator
            .registry
            .instance_semantic_edges()
            .any(|row| row.caller == caller && row.semantics.is_some()),
        "the reducer materialized without claims"
    );
    scene.native.scene.source.kill(7);
    scene.native.scene.coordinator.observe_empty_pass(
        &mut UnavailableImageGuard,
        &mut scene.native.cookies,
        "test claim-less exit",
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
        "the proven-exited caller with a claim-less child retires"
    );
    let folded = crate::inventory::render_json(&scene.native.scene.coordinator, "test", 0, 1001, 2);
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
            ("unknown (no operation evidence)", 1),
            ("unknown (semantic capture withheld)", 1),
        ],
        "the folded aggregate records the claim-less label"
    );
    assert_eq!(
        folded["budgets"]["instance_semantic_state"]["unknown_edges"], 1,
        "the claim-less child counts unknown"
    );
}
