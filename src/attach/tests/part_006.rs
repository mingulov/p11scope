
#[test]
fn quarantine_maps_a_multi_group_to_its_member_slots() {
    let link = RegisteredLink::MultiUProbe {
        program: "p11_return",
        slots: vec![3, 5],
        fds: Vec::new(),
        registration: None,
    };
    assert_eq!(
        DetachQuarantine::of_link(&link),
        vec![DetachQuarantine::Slot(3), DetachQuarantine::Slot(5)]
    );
}

#[test]
fn global_quarantine_refuses_every_addition() {
    let quarantine: std::collections::BTreeSet<DetachQuarantine> =
        [DetachQuarantine::Global].into_iter().collect();
    let reasons: std::collections::BTreeMap<DetachQuarantine, String> = [(
        DetachQuarantine::Global,
        "closing selected native admission: link not found".to_string(),
    )]
    .into_iter()
    .collect();
    assert!(
        attachment_admission_for(&quarantine, &reasons, &ProposedAttachment::Slots(vec![7]),)
            .is_err()
    );
    assert!(
        attachment_admission_for(
            &quarantine,
            &reasons,
            &ProposedAttachment::Dynamic {
                context: 1,
                object: PinnedObjectId(3),
                file_offset: 0x1000,
                cookie: 0x5555,
            },
        )
        .is_err()
    );
    assert!(
        attachment_admission_for(&quarantine, &reasons, &ProposedAttachment::Diagnostic).is_err()
    );
    attachment_admission_for(&quarantine, &reasons, &ProposedAttachment::None)
        .expect("an empty proposal admits");
}

#[test]
fn empty_quarantine_admits_everything() {
    let quarantine: std::collections::BTreeSet<DetachQuarantine> =
        std::collections::BTreeSet::new();
    let reasons: std::collections::BTreeMap<DetachQuarantine, String> =
        std::collections::BTreeMap::new();
    attachment_admission_for(&quarantine, &reasons, &ProposedAttachment::Slots(vec![7]))
        .expect("slots admit with no failures");
    attachment_admission_for(
        &quarantine,
        &reasons,
        &ProposedAttachment::Dynamic {
            context: 1,
            object: PinnedObjectId(3),
            file_offset: 0x1000,
            cookie: 0x5555,
        },
    )
    .expect("hooks admit with no failures");
    attachment_admission_for(&quarantine, &reasons, &ProposedAttachment::Diagnostic)
        .expect("diagnostics admit with no failures");
}

/// A dummy aya uprobe link id for identity-projection tests. Never
/// attached; only `DetachQuarantine::of_link` (which ignores the id)
/// reads these links, plus one privileged probe that detaches one as
/// an unknown-id lookup (a userspace table miss, no kernel call).
/// SAFETY: `UProbeLinkId` (aya 0.14.0-p2) is a plain id value: nested
/// enums over `RawFd` integers, no `Drop`, no kernel ownership. All-zero
/// bytes select each enum's first variant (`One`/`FdLinkId`) with fd 0,
/// a valid (if meaningless) value that is safe to create, match, and
/// drop. These dummies never reach real attach/detach.
fn dummy_uprobe_link_id() -> UProbeLinkId {
    unsafe { std::mem::MaybeUninit::<UProbeLinkId>::zeroed().assume_init() }
}

/// A dummy aya raw-tracepoint link id, same contract as
/// [`dummy_uprobe_link_id`]: `RawTracePointLinkId` wraps `FdLinkId`
/// (`RawFd`), so all-zero bytes are the valid id 0.
fn dummy_raw_link_id() -> RawTracePointLinkId {
    unsafe { std::mem::MaybeUninit::<RawTracePointLinkId>::zeroed().assume_init() }
}

/// A dummy aya btf-tracepoint link id, same contract as
/// [`dummy_uprobe_link_id`]: `BtfTracePointLinkId` wraps `FdLinkId`
/// (`RawFd`), so all-zero bytes are the valid id 0.
fn dummy_btf_link_id() -> BtfTracePointLinkId {
    unsafe { std::mem::MaybeUninit::<BtfTracePointLinkId>::zeroed().assume_init() }
}

#[test]
fn quarantine_of_link_maps_a_single_uprobe_to_its_slot() {
    let link = RegisteredLink::UProbe {
        program: "p11_return",
        slot: 7,
        id: dummy_uprobe_link_id(),
        registration: None,
    };
    assert_eq!(
        DetachQuarantine::of_link(&link),
        vec![DetachQuarantine::Slot(7)]
    );
}

#[test]
fn revival_detached_from_clears_a_healthy_slot() {
    let retired: std::collections::BTreeSet<usize> = std::collections::BTreeSet::from([0, 1]);
    let cleared = revival_detached_from(
        &[],
        &std::collections::BTreeMap::new(),
        &std::collections::BTreeSet::new(),
        false,
        &retired,
    );
    assert_eq!(cleared, std::collections::BTreeSet::from([0, 1]));
}

#[test]
fn revival_detached_from_skips_a_quarantined_slot() {
    // A Multi detach failure quarantines the slot: revival must not
    // re-clear it every tick (fail closed to a fresh slot).
    let retired: std::collections::BTreeSet<usize> = std::collections::BTreeSet::from([0, 1]);
    let quarantine: std::collections::BTreeSet<DetachQuarantine> =
        std::collections::BTreeSet::from([DetachQuarantine::Slot(0)]);
    let cleared = revival_detached_from(
        &[],
        &std::collections::BTreeMap::new(),
        &quarantine,
        false,
        &retired,
    );
    assert_eq!(cleared, std::collections::BTreeSet::from([1]));
}

#[test]
fn revival_detached_from_global_quarantine_clears_nothing() {
    let retired: std::collections::BTreeSet<usize> = std::collections::BTreeSet::from([0, 1]);
    let quarantine: std::collections::BTreeSet<DetachQuarantine> =
        std::collections::BTreeSet::from([DetachQuarantine::Global]);
    let cleared = revival_detached_from(
        &[],
        &std::collections::BTreeMap::new(),
        &quarantine,
        false,
        &retired,
    );
    assert!(
        cleared.is_empty(),
        "global quarantine clears nothing: {cleared:?}"
    );
}

#[test]
fn revival_detached_from_blocked_clears_nothing() {
    // Singles, a blocking native retirement, or a group deferral:
    // the wrapper folds these into `blocked`.
    let retired: std::collections::BTreeSet<usize> = std::collections::BTreeSet::from([0]);
    let cleared = revival_detached_from(
        &[],
        &std::collections::BTreeMap::new(),
        &std::collections::BTreeSet::new(),
        true,
        &retired,
    );
    assert!(cleared.is_empty());
}

#[test]
fn revival_detached_from_skips_a_covered_slot() {
    // The extraction keeps the existing link-coverage gate.
    let link = RegisteredLink::UProbe {
        program: "p11_return",
        slot: 0,
        id: dummy_uprobe_link_id(),
        registration: None,
    };
    let retired: std::collections::BTreeSet<usize> = std::collections::BTreeSet::from([0, 1]);
    let cleared = revival_detached_from(
        std::slice::from_ref(&link),
        &std::collections::BTreeMap::new(),
        &std::collections::BTreeSet::new(),
        false,
        &retired,
    );
    assert_eq!(cleared, std::collections::BTreeSet::from([1]));
}

#[test]
fn quarantine_of_link_maps_a_dynamic_hook_to_its_identity() {
    let link = RegisteredLink::DynamicUProbe {
        program: "function_list_entry",
        context: LoaderContextId::from_case_id(0),
        object: PinnedObjectId(3),
        file_offset: 0x1000,
        cookie: 0x5555,
        abi: Some(HookAbi::FunctionList),
        id: IndividualLinkId::Perf(dummy_uprobe_link_id()),
    };
    assert_eq!(
        DetachQuarantine::of_link(&link),
        vec![DetachQuarantine::Dynamic {
            context: 1,
            object: PinnedObjectId(3),
            file_offset: 0x1000,
            cookie: 0x5555,
        }]
    );
}

/// Quarantine, snapshot and context matching key on the hook tuple
/// (program/context/object/offset/cookie), never on how the hook is
/// linked: a perf id and a multi link fd at the same tuple share one
/// identity.
#[test]
fn quarantine_of_link_ignores_the_dynamic_link_id_variant() {
    use super::IndividualLinkId;
    let multi_fd = || -> std::os::fd::OwnedFd { std::fs::File::open("/dev/null").unwrap().into() };
    let perf = RegisteredLink::DynamicUProbe {
        program: "dl_debug_state",
        context: LoaderContextId::from_case_id(0),
        object: PinnedObjectId(3),
        file_offset: 0x1000,
        cookie: 0x5555,
        abi: None,
        id: IndividualLinkId::Perf(dummy_uprobe_link_id()),
    };
    let multi = RegisteredLink::DynamicUProbe {
        program: "dl_debug_state",
        context: LoaderContextId::from_case_id(0),
        object: PinnedObjectId(3),
        file_offset: 0x1000,
        cookie: 0x5555,
        abi: None,
        id: IndividualLinkId::Multi(multi_fd()),
    };
    assert_eq!(
        DetachQuarantine::of_link(&perf),
        DetachQuarantine::of_link(&multi)
    );
    assert_eq!(perf.context(), multi.context());
    assert_eq!(perf.producer(), multi.producer());
}

#[test]
fn quarantine_of_link_shares_one_identity_across_loader_and_export_programs() {
    // Entry/return and loader/export programs at the same hook tuple
    // share one quarantine identity: the key omits program/ABI by
    // design (fail-closed; see `DetachQuarantine::Dynamic`).
    let loader = RegisteredLink::DynamicUProbe {
        program: "dl_debug_state",
        context: LoaderContextId::from_case_id(0),
        object: PinnedObjectId(3),
        file_offset: 0x1000,
        cookie: 0x5555,
        abi: None,
        id: IndividualLinkId::Perf(dummy_uprobe_link_id()),
    };
    let export = RegisteredLink::DynamicUProbe {
        program: "function_list_return",
        context: LoaderContextId::from_case_id(0),
        object: PinnedObjectId(3),
        file_offset: 0x1000,
        cookie: 0x5555,
        abi: Some(HookAbi::FunctionList),
        id: IndividualLinkId::Perf(dummy_uprobe_link_id()),
    };
    assert_eq!(
        DetachQuarantine::of_link(&loader),
        DetachQuarantine::of_link(&export)
    );
}

#[test]
fn quarantine_of_link_maps_unattributed_links_globally() {
    let diagnostic = RegisteredLink::DiagnosticUProbe {
        program: "p11_entry",
        id: IndividualLinkId::Perf(dummy_uprobe_link_id()),
    };
    let raw = RegisteredLink::RawTracePoint {
        program: "sched_process_exec",
        id: dummy_raw_link_id(),
    };
    let btf = RegisteredLink::BtfTracePoint {
        program: "task_newtask",
        id: dummy_btf_link_id(),
    };
    for link in [&diagnostic, &raw, &btf] {
        assert_eq!(
            DetachQuarantine::of_link(link),
            vec![DetachQuarantine::Global],
            "unattributed links quarantine globally"
        );
    }
}

#[test]
fn quarantine_partition_splits_mixed_proposals() {
    let quarantine: std::collections::BTreeSet<DetachQuarantine> =
        [DetachQuarantine::Slot(7)].into_iter().collect();
    let reasons: std::collections::BTreeMap<DetachQuarantine, String> = [(
        DetachQuarantine::Slot(7),
        "detaching p11_return: link not found".to_string(),
    )]
    .into_iter()
    .collect();
    // Mixed: the quarantined index splits out, unrelated proceed.
    let (admitted, quarantined) = partition_slots(&quarantine, &reasons, &[7, 8])
        .expect("a mixed proposal partitions instead of refusing");
    assert_eq!(admitted, vec![8]);
    assert_eq!(quarantined, vec![7]);
    // All quarantined: nothing admitted, all listed.
    let (admitted, quarantined) = partition_slots(&quarantine, &reasons, &[7])
        .expect("an all-quarantined proposal partitions");
    assert!(admitted.is_empty());
    assert_eq!(quarantined, vec![7]);
    // Empty and healthy proposals pass through.
    let (admitted, quarantined) =
        partition_slots(&quarantine, &reasons, &[]).expect("an empty proposal partitions");
    assert!(admitted.is_empty() && quarantined.is_empty());
    let (admitted, quarantined) =
        partition_slots(&quarantine, &reasons, &[8, 9]).expect("a healthy proposal partitions");
    assert_eq!(admitted, vec![8, 9]);
    assert!(quarantined.is_empty());
}

#[test]
fn quarantine_partition_keeps_global_whole_batch() {
    let quarantine: std::collections::BTreeSet<DetachQuarantine> =
        [DetachQuarantine::Global].into_iter().collect();
    let reasons: std::collections::BTreeMap<DetachQuarantine, String> = [(
        DetachQuarantine::Global,
        "closing selected native admission: link not found".to_string(),
    )]
    .into_iter()
    .collect();
    // A global quarantine refuses every non-empty batch, as before.
    assert!(
        partition_slots(&quarantine, &reasons, &[7, 8]).is_err(),
        "global stays whole-batch"
    );
    // An empty proposal still admits (idempotent no-op).
    let (admitted, quarantined) = partition_slots(&quarantine, &reasons, &[])
        .expect("an empty proposal admits under global quarantine");
    assert!(admitted.is_empty() && quarantined.is_empty());
}

#[test]
fn quarantine_record_then_partition_refuses_only_the_failed_slot() {
    // Production wiring (no Session/BPF): the failed link's identity
    // records through the shared record path, then the batch partitions.
    let link = RegisteredLink::UProbe {
        program: "p11_return",
        slot: 7,
        id: dummy_uprobe_link_id(),
        registration: None,
    };
    let keys = DetachQuarantine::of_link(&link);
    let mut quarantine = std::collections::BTreeSet::new();
    let mut reasons = std::collections::BTreeMap::new();
    let mut failures = Vec::new();
    record_detach_quarantine(
        &mut quarantine,
        &mut reasons,
        &mut failures,
        keys,
        "detaching p11_return: link not found".to_string(),
    );
    assert_eq!(failures.len(), 1, "the failure message is kept");
    let (admitted, quarantined) = partition_slots(&quarantine, &reasons, &[7, 8])
        .expect("the mixed batch partitions around the failed slot");
    assert_eq!(admitted, vec![8]);
    assert_eq!(quarantined, vec![7]);
    let refused =
        attachment_admission_for(&quarantine, &reasons, &ProposedAttachment::Slots(vec![7]))
            .unwrap_err()
            .to_string();
    assert!(refused.contains("slot 7"), "{refused}");
    assert!(refused.contains("detaching p11_return"), "{refused}");
    attachment_admission_for(&quarantine, &reasons, &ProposedAttachment::Slots(vec![8]))
        .expect("the unrelated slot admits");
}

#[test]
fn quarantine_record_then_admit_refuses_only_the_failed_dynamic_hook() {
    let link = RegisteredLink::DynamicUProbe {
        program: "dl_debug_state",
        context: LoaderContextId::from_case_id(0),
        object: PinnedObjectId(3),
        file_offset: 0x1000,
        cookie: 0x5555,
        abi: None,
        id: IndividualLinkId::Perf(dummy_uprobe_link_id()),
    };
    let keys = DetachQuarantine::of_link(&link);
    let mut quarantine = std::collections::BTreeSet::new();
    let mut reasons = std::collections::BTreeMap::new();
    let mut failures = Vec::new();
    record_detach_quarantine(
        &mut quarantine,
        &mut reasons,
        &mut failures,
        keys,
        "detaching dl_debug_state: link not found".to_string(),
    );
    let same = ProposedAttachment::Dynamic {
        context: 1,
        object: PinnedObjectId(3),
        file_offset: 0x1000,
        cookie: 0x5555,
    };
    let refused = attachment_admission_for(&quarantine, &reasons, &same)
        .unwrap_err()
        .to_string();
    assert!(refused.contains("quarantined"), "{refused}");
    assert!(refused.contains("detaching dl_debug_state"), "{refused}");
    let other_cookie = ProposedAttachment::Dynamic {
        context: 1,
        object: PinnedObjectId(3),
        file_offset: 0x1000,
        cookie: 0x5556,
    };
    attachment_admission_for(&quarantine, &reasons, &other_cookie)
        .expect("an unrelated hook admits");
    attachment_admission_for(&quarantine, &reasons, &ProposedAttachment::Slots(vec![7]))
        .expect("slots admit beside a dynamic quarantine");
}

#[test]
fn quarantine_stop_flags_only_a_global_quarantine() {
    let empty: std::collections::BTreeSet<DetachQuarantine> = std::collections::BTreeSet::new();
    assert!(!is_quarantine_stopped(&empty), "empty never stops");
    let slot: std::collections::BTreeSet<DetachQuarantine> =
        [DetachQuarantine::Slot(7)].into_iter().collect();
    assert!(
        !is_quarantine_stopped(&slot),
        "a per-slot quarantine admits unrelated targets"
    );
    let dynamic: std::collections::BTreeSet<DetachQuarantine> = [DetachQuarantine::Dynamic {
        context: 1,
        object: PinnedObjectId(3),
        file_offset: 0x1000,
        cookie: 0x5555,
    }]
    .into_iter()
    .collect();
    assert!(
        !is_quarantine_stopped(&dynamic),
        "a per-hook quarantine admits unrelated targets"
    );
    let global: std::collections::BTreeSet<DetachQuarantine> =
        [DetachQuarantine::Global].into_iter().collect();
    assert!(
        is_quarantine_stopped(&global),
        "a global quarantine keeps the session-wide refusal"
    );
}

#[test]
fn quarantine_record_keeps_the_first_reason_per_unit() {
    let mut quarantine = std::collections::BTreeSet::new();
    let mut reasons = std::collections::BTreeMap::new();
    let mut failures = Vec::new();
    record_detach_quarantine(
        &mut quarantine,
        &mut reasons,
        &mut failures,
        vec![DetachQuarantine::Slot(7)],
        "first failure".to_string(),
    );
    record_detach_quarantine(
        &mut quarantine,
        &mut reasons,
        &mut failures,
        vec![DetachQuarantine::Slot(7)],
        "second failure".to_string(),
    );
    assert_eq!(failures.len(), 2, "every message is kept");
    assert_eq!(
        reasons.get(&DetachQuarantine::Slot(7)).map(String::as_str),
        Some("first failure"),
        "the first reason wins"
    );
}

#[test]
fn unsupported_environment_hint_preserves_the_underlying_error_chain() {
    #[derive(Debug)]
    struct Injected;
    impl std::fmt::Display for Injected {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("injected loader failure")
        }
    }
    impl std::error::Error for Injected {}

    let error = unsupported_environment_context(
        anyhow::Error::new(Injected).context("loading required typed task_newtask"),
    );
    assert!(error.downcast_ref::<Injected>().is_some());
    let rendered = format!("{error:#}");
    assert!(rendered.contains("loading required typed task_newtask"));
    assert!(rendered.contains("injected loader failure"));
    assert!(rendered.contains(UNSUPPORTED_ENV_HINT));
}

/// A changed-pin refusal keeps its own typed cause and exact text
/// and never gains the privilege hint, wrapped or bare; any other
/// start failure still does (the twin).
#[test]
fn changed_pin_refusal_never_gets_the_unsupported_environment_hint() {
    for (label, error) in [
        ("bare", anyhow::Error::new(PinnedProviderChanged)),
        (
            "wrapped",
            anyhow::Error::new(PinnedProviderChanged).context("attaching the plan"),
        ),
    ] {
        let error = unsupported_environment_context(error);
        assert!(
            error.downcast_ref::<PinnedProviderChanged>().is_some(),
            "{label}: the typed cause survives"
        );
        let rendered = format!("{error:#}");
        assert!(
            !rendered.contains(UNSUPPORTED_ENV_HINT),
            "{label}: {rendered}"
        );
    }
    assert_eq!(
        format!(
            "{}",
            unsupported_environment_context(anyhow::Error::new(PinnedProviderChanged))
        ),
        "a pinned provider object changed before attach; refusing to observe changed bytes"
    );
    let other = unsupported_environment_context(anyhow::anyhow!("map create failed"));
    assert_eq!(format!("{other}"), UNSUPPORTED_ENV_HINT);
    for (label, error) in [
        (
            "bare",
            anyhow::Error::new(PinnedProviderChangedWhileAttaching),
        ),
        (
            "wrapped",
            anyhow::Error::new(PinnedProviderChangedWhileAttaching).context("attaching the plan"),
        ),
    ] {
        let error = unsupported_environment_context(error);
        assert!(
            error
                .downcast_ref::<PinnedProviderChangedWhileAttaching>()
                .is_some(),
            "while-attaching {label}: the typed cause survives"
        );
        let rendered = format!("{error:#}");
        assert!(
            !rendered.contains(UNSUPPORTED_ENV_HINT),
            "while-attaching {label}: {rendered}"
        );
    }
    assert_eq!(
        format!(
            "{}",
            unsupported_environment_context(anyhow::Error::new(
                PinnedProviderChangedWhileAttaching
            ))
        ),
        "a pinned provider object changed while attaching; refusing to observe changed bytes"
    );
}

/// Every changed-pin raise site on the session start path raises the
/// typed cause (two before, two while attaching), never an untyped
/// message: the attach-plan site returns through the environment
/// hint wrapper on the scan-seal and selected starts.
#[test]
fn changed_pin_raise_sites_are_typed() {
    let source = crate::test_support::split_sources::read("src/attach.rs");
    let start = pin_body(source, "    pub(super) fn start_on_backend(", "\n    }\n").unwrap();
    let plan = pin_body(source, "    pub(crate) fn attach_plan(", "\n    }\n").unwrap();
    for (label, body) in [("start_on_backend", start), ("attach_plan", plan)] {
        assert_eq!(
            body.matches("return Err(PinnedProviderChanged.into());")
                .count(),
            1,
            "{label}: the pre-attach check is typed"
        );
        assert_eq!(
            body.matches("return Err(PinnedProviderChangedWhileAttaching.into());")
                .count(),
            1,
            "{label}: the post-attach check is typed"
        );
        assert_eq!(
            body.matches("check_unchanged_in_time()").count(),
            2,
            "{label}: exactly the two checks above"
        );
        assert!(
            !body.contains("provider object changed"),
            "{label}: no untyped text"
        );
    }
    assert!(
        plan.find("PinnedProviderChanged.into()") < plan.find("attach_targets("),
        "attach_plan checks before attaching"
    );
    assert!(
        plan.find("attach_targets(") < plan.find("PinnedProviderChangedWhileAttaching"),
        "attach_plan rechecks after attaching"
    );
}

#[test]
fn unsupported_environment_hint_names_the_minimal_live_set() {
    for cap in [
        "CAP_BPF",
        "CAP_CHECKPOINT_RESTORE",
        "CAP_DAC_READ_SEARCH",
        "CAP_PERFMON",
        "CAP_SYS_PTRACE",
    ] {
        assert!(
            UNSUPPORTED_ENV_HINT.contains(cap),
            "the hint must name {cap}: {UNSUPPORTED_ENV_HINT}"
        );
    }
    assert!(
        !UNSUPPORTED_ENV_HINT.contains("CAP_SYS_ADMIN"),
        "the default lane never needs CAP_SYS_ADMIN: {UNSUPPORTED_ENV_HINT}"
    );
    for cause in ["LSM", "seccomp"] {
        assert!(
            UNSUPPORTED_ENV_HINT.contains(cause),
            "the hint must name {cause} enforcement: {UNSUPPORTED_ENV_HINT}"
        );
    }
}

use super::*;

#[test]
fn verifier_budget_refusal_gets_verifier_hint_not_privilege_hint() {
    let error = unsupported_environment_context(
        anyhow::Error::new(aya::programs::ProgramError::LoadError {
            io_error: std::io::Error::from_raw_os_error(libc::E2BIG),
            verifier_log: aya_obj::VerifierLog::new("Processed 1000001 insn".to_string()),
        })
        .context("loading p11_return"),
    );
    let rendered = format!("{error:#}");
    assert!(rendered.contains("loading p11_return"), "{rendered}");
    assert!(rendered.contains("too complex"), "{rendered}");
    assert!(rendered.contains("p11scope doctor"), "{rendered}");
    assert!(!rendered.contains("CAP_BPF"), "{rendered}");
    assert!(!rendered.contains(UNSUPPORTED_ENV_HINT), "{rendered}");
}

#[test]
fn log_exhaustion_refusal_gets_verifier_hint_not_privilege_hint() {
    let error = unsupported_environment_context(
        anyhow::Error::new(aya::programs::ProgramError::LoadError {
            io_error: std::io::Error::from_raw_os_error(libc::ENOSPC),
            verifier_log: aya_obj::VerifierLog::new("truncated verifier dump".to_string()),
        })
        .context("loading p11_return"),
    );
    let rendered = format!("{error:#}");
    assert!(rendered.contains("loading p11_return"), "{rendered}");
    assert!(
        rendered.contains("verifier log filled during a very long check"),
        "{rendered}"
    );
    assert!(!rendered.contains("too complex"), "{rendered}");
    assert!(rendered.contains("p11scope doctor"), "{rendered}");
    assert!(!rendered.contains("CAP_BPF"), "{rendered}");
    assert!(!rendered.contains(UNSUPPORTED_ENV_HINT), "{rendered}");
}

#[test]
fn budget_hint_names_e2big_for_complexity_refusals() {
    let error = unsupported_environment_context(
        anyhow::Error::new(aya::programs::ProgramError::LoadError {
            io_error: std::io::Error::from_raw_os_error(libc::E2BIG),
            verifier_log: aya_obj::VerifierLog::new("Processed 1000001 insn".to_string()),
        })
        .context("loading p11_return"),
    );
    let rendered = format!("{error:#}");
    assert!(rendered.contains("(E2BIG)"), "{rendered}");
    assert!(!rendered.contains("ENOSPC"), "{rendered}");
}

#[test]
fn log_exhaustion_hint_names_enospc_not_e2big() {
    let error = unsupported_environment_context(
        anyhow::Error::new(aya::programs::ProgramError::LoadError {
            io_error: std::io::Error::from_raw_os_error(libc::ENOSPC),
            verifier_log: aya_obj::VerifierLog::new("truncated verifier dump".to_string()),
        })
        .context("loading p11_return"),
    );
    let rendered = format!("{error:#}");
    assert!(
        rendered.contains("verifier log filled during a very long check"),
        "{rendered}"
    );
    assert!(
        rendered.contains("usually the complexity limit"),
        "{rendered}"
    );
    assert!(!rendered.contains("too complex"), "{rendered}");
    assert!(rendered.contains("ENOSPC"), "{rendered}");
    assert!(!rendered.contains("(E2BIG)"), "{rendered}");
    assert!(!rendered.contains(UNSUPPORTED_ENV_HINT), "{rendered}");
}

#[test]
fn permission_refusal_keeps_unsupported_environment_hint() {
    let error = unsupported_environment_context(
        anyhow::Error::new(aya::programs::ProgramError::LoadError {
            io_error: std::io::Error::from_raw_os_error(libc::EPERM),
            verifier_log: aya_obj::VerifierLog::new("denied".to_string()),
        })
        .context("loading p11_return"),
    );
    let rendered = format!("{error:#}");
    assert!(rendered.contains("loading p11_return"), "{rendered}");
    assert!(rendered.contains(UNSUPPORTED_ENV_HINT), "{rendered}");
    assert!(!rendered.contains("too complex"), "{rendered}");
}

#[test]
fn refused_program_load_prints_bounded_summary_not_raw_log() {
    // A refused Detailed program used to dump aya's whole verifier log
    // on stderr (up to about 16 MiB after a log-exhausting refusal).
    // The seam keeps the program name, the errno name and number, and
    // a short tail of the log, naming the truncation with the original
    // byte count — the same bounded shape as the inventory gap reason.
    let log = format!("{}TAIL-MARKER", "f".repeat(300 * 1024 - 11));
    assert_eq!(log.len(), 300 * 1024);
    let error = unsupported_environment_context(
        anyhow::Error::new(aya::programs::ProgramError::LoadError {
            io_error: std::io::Error::from_raw_os_error(libc::E2BIG),
            verifier_log: aya_obj::VerifierLog::new(log),
        })
        .context("loading p11_return"),
    );
    let rendered = format!("{error:#}");
    assert!(
        rendered.len() <= 1024,
        "seam output must stay bounded: {} bytes",
        rendered.len()
    );
    assert!(
        rendered.contains(r#"program "p11_return" refused"#),
        "{rendered}"
    );
    assert!(rendered.contains("E2BIG (os error 7)"), "{rendered}");
    assert!(rendered.contains("TAIL-MARKER"), "{rendered}");
    assert!(rendered.contains("307200 verifier-log bytes"), "{rendered}");
    assert!(
        !rendered.contains(&"f".repeat(1024)),
        "the raw log must not survive the seam"
    );
}

#[test]
fn counter_root_refusal_names_the_program_from_its_loading_context() {
    // Counter-root loads name the program as `loading private counter
    // root {program}` (src/attach/counter_banks.rs:2485,
    // `validate_and_load`); a non-budget refusal there must name the
    // program, not "unknown program". Fails while the extractor misses
    // that shape.
    let error = unsupported_environment_context(
        anyhow::Error::new(aya::programs::ProgramError::LoadError {
            io_error: std::io::Error::from_raw_os_error(libc::EPERM),
            verifier_log: aya_obj::VerifierLog::new("denied".to_string()),
        })
        .context("loading private counter root function_list_return"),
    );
    let rendered = format!("{error:#}");
    assert!(
        rendered.contains(r#"program "function_list_return" refused"#),
        "{rendered}"
    );
    assert!(!rendered.contains("unknown program"), "{rendered}");
}

/// The production wrappers the CLI-level stderr mirror reproduces: `run`
/// adds the start context (`run.rs`), `main` adds the `p11scope: ` prefix
/// (`main.rs`). Both the mirror and the pin below read these constants,
/// so drift in either direction fails a test.
const STDERR_MIRROR_START_CONTEXT: &str = "starting attach session";
const STDERR_MIRROR_MAIN_PREFIX: &str = "p11scope: ";

fn production_wrappers_match(main: &str, run: &str) -> bool {
    main.contains(&format!("\"{STDERR_MIRROR_MAIN_PREFIX}{{e:#}}\""))
        && run.contains(&format!(".context(\"{STDERR_MIRROR_START_CONTEXT}\")"))
}

#[test]
fn stderr_bound_mirror_pins_production_wrappers() {
    // The CLI-level bound test mirrors the `run`/`main` wrappers as
    // literals because the binary entry point is not callable from a
    // unit test; this pin fails if production or the mirror drifts. The
    // mutants prove the pin itself is non-vacuous.
    // Runtime read, not `include_str!` (round-7 depcheck rule:
    // data-includes of Rust-shaped files refuse as ambiguous).
    let main_text = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/main.rs"),
    )
    .expect("read bin main source");
    let run =
        crate::test_support::split_sources::item_body("src/run.rs", "fn attach_session_context");
    assert!(
        production_wrappers_match(&main_text, run),
        "the mirror must track the production wrappers"
    );
    let main_mutant = main_text.replacen("p11scope: {e:#}", "p11scope!", 1);
    assert_ne!(main_mutant, main_text);
    assert!(
        !production_wrappers_match(&main_mutant, run),
        "a changed main wrapper must fail the pin"
    );
    let run_mutant = run.replace("starting attach session", "beginning");
    assert_ne!(run_mutant, run);
    assert!(
        !production_wrappers_match(&main_text, &run_mutant),
        "a changed run context must fail the pin"
    );
}

#[test]
fn refused_program_start_stays_within_the_stderr_bound() {
    // CLI level: the same wrappers `run`/`capture` (run.rs "starting
    // attach session") and `main` ("p11scope: {e:#}") apply, mirrored
    // here because the binary entry point is not callable from a unit
    // test. The mirror reads the pinned constants above, so drift fails
    // `stderr_bound_mirror_pins_production_wrappers`. The exit code
    // stays 1.
    let log = format!("{}TAIL-MARKER", "f".repeat(300 * 1024 - 11));
    let error = unsupported_environment_context(
        anyhow::Error::new(aya::programs::ProgramError::LoadError {
            io_error: std::io::Error::from_raw_os_error(libc::E2BIG),
            verifier_log: aya_obj::VerifierLog::new(log),
        })
        .context("loading p11_return"),
    );
    let error = error.context(STDERR_MIRROR_START_CONTEXT);
    let stderr = format!("{STDERR_MIRROR_MAIN_PREFIX}{error:#}");
    assert!(
        stderr.len() <= 1024,
        "stderr must stay bounded: {} bytes",
        stderr.len()
    );
    assert!(
        stderr.contains(r#"program "p11_return" refused"#),
        "{stderr}"
    );
    assert!(stderr.contains("E2BIG (os error 7)"), "{stderr}");
    assert!(stderr.contains("TAIL-MARKER"), "{stderr}");
    assert!(stderr.contains("307200 verifier-log bytes"), "{stderr}");
    assert_eq!(crate::failure_exit_code(&error), 1);
}

#[test]
fn stderr_bound_leaves_room_for_hint_and_wrappers() {
    // Premise behind the CLI-level stderr bound: every hint plus the
    // fixed `main`/`run` wrappers must leave room for the bounded
    // refusal summary within 1024 bytes. Lengthening a hint past this
    // fails here instead of silently breaking the bound.
    let wrappers = STDERR_MIRROR_MAIN_PREFIX.len()
        + STDERR_MIRROR_START_CONTEXT.len()
        + ": ".len()
        + ": ".len()
        + 1;
    for hint in [
        UNSUPPORTED_ENV_HINT,
        VERIFIER_BUDGET_HINT,
        VERIFIER_BUDGET_HINT_LOG_EXHAUSTION,
    ] {
        assert!(
            hint.len() + STDERR_LOAD_REFUSAL_MAX_BYTES + wrappers <= 1024,
            "hint too long for the stderr bound: {} bytes",
            hint.len()
        );
    }
}
