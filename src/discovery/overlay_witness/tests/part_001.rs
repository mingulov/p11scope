
fn overlay_held() -> MappedFile {
    MappedFile {
        identity: FileIdentity { dev: 42, ino: 7 },
        fs_magic: Some(OVERLAYFS_SUPER_MAGIC),
    }
}

#[test]
fn predicate_requires_overlay_and_equality() {
    let held = overlay_held();
    assert!(original_file_witness_required(&held, &held.identity));
    let other = FileIdentity { dev: 42, ino: 9 };
    assert!(!original_file_witness_required(&held, &other));
    let ext4 = MappedFile {
        identity: held.identity,
        fs_magic: Some(0xef53),
    };
    assert!(!original_file_witness_required(&ext4, &held.identity));
    assert!(!original_file_witness_required(&ext4, &other));
}

#[test]
fn predicate_fails_closed_on_unproven_filesystem() {
    let held = MappedFile {
        identity: FileIdentity { dev: 42, ino: 7 },
        fs_magic: None,
    };
    assert!(original_file_witness_required(&held, &held.identity));
    let other = FileIdentity { dev: 42, ino: 9 };
    assert!(!original_file_witness_required(&held, &other));
}

#[test]
fn gap_reasons_are_four_fixed_strings() {
    assert_eq!(ORIGINAL_FILE_UNPROVEN, "original_file_unproven");
    let reasons = [
        (
            WitnessVerdict::OtherFile,
            "original_file_unproven: the kernel witness proved another file",
        ),
        (
            WitnessVerdict::Failed(WitnessFailure::BudgetExhausted),
            "original_file_unproven: witness query budget exhausted",
        ),
        (
            WitnessVerdict::Failed(WitnessFailure::Unavailable),
            "original_file_unproven: kernel witness unavailable",
        ),
        (
            WitnessVerdict::Failed(WitnessFailure::AnchorBindingFailed),
            "original_file_unproven: witness anchor binding failed",
        ),
    ];
    for (verdict, expected) in reasons {
        assert_eq!(verdict.gap_reason(), Some(expected));
        assert!(expected.starts_with(ORIGINAL_FILE_UNPROVEN));
    }
    assert_eq!(WitnessVerdict::SameFile.gap_reason(), None);
}

#[test]
fn budget_size_is_pinned() {
    assert_eq!(OVERLAY_WITNESS_QUERIES_PER_SCAN, 8);
}

/// Census timeouts report their own stage per site (retryable),
/// while pressure and hard failures keep the legacy stage
/// (fail-closed): the two causes are never conflated in logs or
/// gaps.
#[test]
fn census_timeouts_report_timeout_stages() {
    let timeout = CensusError::Timeout;
    let hard = CensusError::Unavailable("injected".into());
    for (timeout_stage, legacy_stage) in [
        (WitnessStage::FdCensusTimeout, WitnessStage::FdCensus),
        (WitnessStage::AnchorOfferTimeout, WitnessStage::AnchorOffer),
        (
            WitnessStage::AnchorReconcileTimeout,
            WitnessStage::AnchorReconcile,
        ),
    ] {
        assert_eq!(
            census_failure_stage(timeout_stage, legacy_stage, &timeout),
            timeout_stage,
            "a stall reports the timeout stage"
        );
        assert_eq!(
            census_failure_stage(timeout_stage, legacy_stage, &hard),
            legacy_stage,
            "a hard failure keeps the legacy stage"
        );
    }
    assert_eq!(
        offer_failure_stage(Some(AnchorDeny::CensusTimeout)),
        WitnessStage::AnchorOfferTimeout,
        "a timed-out offer reports the timeout stage"
    );
    for deny in [
        None,
        Some(AnchorDeny::FdHeadroom),
        Some(AnchorDeny::AnchorCap),
        Some(AnchorDeny::AnchorNotInstalled),
        Some(AnchorDeny::CaptureWatched),
    ] {
        assert_eq!(
            offer_failure_stage(deny),
            WitnessStage::AnchorOffer,
            "a non-timeout refusal keeps the legacy stage: {deny:?}"
        );
    }
}

/// The timeout stages carry machine tokens and plain-words notes
/// that name the retry: exact strings, no pids or paths.
#[test]
fn timeout_stages_carry_tokens_and_retry_notes() {
    for (stage, token) in [
        (WitnessStage::FdCensusTimeout, "fd_census_timeout"),
        (WitnessStage::AnchorOfferTimeout, "anchor_offer_timeout"),
        (
            WitnessStage::AnchorReconcileTimeout,
            "anchor_reconcile_timeout",
        ),
    ] {
        let diagnosis = WitnessDiagnosis { stage };
        assert_eq!(diagnosis.stage_token(), token);
        let note = diagnosis.note();
        assert!(
            (note.contains("timed out") || note.contains("timeout"))
                && note.contains("retryable next pass"),
            "the note names the stall and the retry: {note}"
        );
        assert!(
            !note.contains("42") && !note.contains('/'),
            "notes name no pids or paths: {note}"
        );
    }
}

#[test]
fn generation_mint_increments_and_overflow_fail_closes() {
    assert_eq!(next_witness_generation(0), Some(1));
    assert_eq!(next_witness_generation(7), Some(8));
    assert_eq!(next_witness_generation(u64::MAX), None);
    assert_eq!(
        next_witness_generation(u64::from(u32::MAX) - 2),
        Some(u64::from(u32::MAX) - 1)
    );
    assert_eq!(next_witness_generation(u64::from(u32::MAX) - 1), None);
    assert_eq!(next_witness_generation(u64::from(u32::MAX)), None);
}

fn confirmed_with(mapped: crate::discovery::sweep_attribution::MappedIdentities) -> Confirmation {
    Confirmation::Confirmed(crate::discovery::sweep_attribution::ConfirmedRead {
        start_time: 1,
        exe: crate::discovery::caller_registry::ExeIdentity {
            dev: 1,
            ino: 2,
            mtime_secs: 0,
            mtime_nanos: 0,
            path: None,
        },
        entries: Vec::new(),
        mapped,
    })
}

#[test]
fn verdict_joins_only_the_anchor_slot() {
    let range = (0x7f00_0000, 0x7f00_1000);
    let mapped = BTreeMap::from([(range, RangeProof::Kernel(WITNESS_SINGLE_ANCHOR_SLOT))]);
    assert_eq!(
        verdict_for_confirmation(&confirmed_with(mapped), &[range]),
        WitnessVerdict::SameFile
    );
    for proof in [
        RangeProof::Kernel(Slot(1)),
        RangeProof::Kernel(Slot(u32::MAX)),
        RangeProof::KernelNone,
    ] {
        let mapped = BTreeMap::from([(range, proof)]);
        assert_eq!(
            verdict_for_confirmation(&confirmed_with(mapped), &[range]),
            WitnessVerdict::OtherFile,
            "a kernel non-membership proof refuses, never joins"
        );
    }
}

#[test]
fn verdict_joins_when_every_refused_range_matches() {
    let fresh = (0x7f00_0000, 0x7f00_1000);
    let fresh2 = (0x7f00_1000, 0x7f00_2000);
    let mapped = BTreeMap::from([
        (fresh, RangeProof::Kernel(WITNESS_SINGLE_ANCHOR_SLOT)),
        (fresh2, RangeProof::Kernel(WITNESS_SINGLE_ANCHOR_SLOT)),
    ]);
    assert_eq!(
        verdict_for_confirmation(&confirmed_with(mapped), &[fresh, fresh2]),
        WitnessVerdict::SameFile
    );
}

#[test]
fn verdict_refuses_when_any_refused_range_proves_another_file() {
    // RED: the mixed-mapping corner (one range same-file, one
    // range another file) must refuse the whole key, not join on
    // the first range.
    let fresh = (0x7f00_0000, 0x7f00_1000);
    let stale = (0x7f00_1000, 0x7f00_2000);
    for proof in [
        RangeProof::Kernel(Slot(1)),
        RangeProof::Kernel(Slot(u32::MAX)),
        RangeProof::KernelNone,
    ] {
        let mapped = BTreeMap::from([
            (fresh, RangeProof::Kernel(WITNESS_SINGLE_ANCHOR_SLOT)),
            (stale, proof),
        ]);
        assert_eq!(
            verdict_for_confirmation(&confirmed_with(mapped), &[fresh, stale]),
            WitnessVerdict::OtherFile,
            "one stale range refuses the whole key"
        );
    }
}

#[test]
fn verdict_is_unavailable_when_any_refused_range_is_unproven() {
    // RED: a refused range with no proof in the confirmation
    // (unmapped since the sweep read) fail-closes the whole key.
    let fresh = (0x7f00_0000, 0x7f00_1000);
    let gone = (0x7f00_1000, 0x7f00_2000);
    let mapped = BTreeMap::from([(fresh, RangeProof::Kernel(WITNESS_SINGLE_ANCHOR_SLOT))]);
    assert_eq!(
        verdict_for_confirmation(&confirmed_with(mapped), &[fresh, gone]),
        WitnessVerdict::Failed(WitnessFailure::Unavailable)
    );
}

#[test]
fn verdict_fail_closes_everything_else() {
    let range = (0x7f00_0000, 0x7f00_1000);
    let unavailable = WitnessVerdict::Failed(WitnessFailure::Unavailable);
    let identity = FileIdentity { dev: 42, ino: 7 };
    for proof in [
        RangeProof::MapFiles(identity),
        RangeProof::Unavailable("the original-file witness refuses userspace proof".into()),
        RangeProof::NotMapped,
    ] {
        let mapped = BTreeMap::from([(range, proof)]);
        assert_eq!(
            verdict_for_confirmation(&confirmed_with(mapped), &[range]),
            unavailable
        );
    }
    assert_eq!(
        verdict_for_confirmation(&confirmed_with(BTreeMap::new()), &[range]),
        unavailable,
        "an unproven range never joins"
    );
    assert_eq!(
        verdict_for_confirmation(
            &Confirmation::Lost(
                crate::discovery::sweep_attribution::AttributionLoss::MapFilesUnavailable,
                "refused".into()
            ),
            &[range]
        ),
        unavailable
    );
    assert_eq!(
        verdict_for_confirmation(&Confirmation::Exited, &[range]),
        unavailable
    );
}

#[test]
fn scoped_collection_skips_the_witness() {
    let held = overlay_held();
    let mut budget = CaptureWorkBudget::default();
    budget.set_collection_work(crate::discovery::scan::CollectionWork::new(|_| true));
    let file = File::open("/dev/null").unwrap();
    let (queries_before, _) = witness_stats_for_test();
    let verdict = prove_original_file(
        std::process::id(),
        &file,
        &held,
        ObjectKey {
            device: p11scope_manifest::maps::Device {
                major: 0,
                minor: 42,
            },
            inode: 7,
        },
        &[(0x7f00_0000, 0x7f00_1000)],
        &mut budget,
    );
    assert_eq!(verdict, WitnessVerdict::Failed(WitnessFailure::Unavailable));
    let (queries_after, _) = witness_stats_for_test();
    assert_eq!(
        queries_before, queries_after,
        "a scoped-collection early-out is not a query"
    );
}

#[test]
fn sweep_budget_size_is_pinned() {
    assert_eq!(OVERLAY_SWEEP_WITNESS_QUERIES_PER_PASS, 8);
}

#[test]
fn no_route_budget_is_pinned() {
    // RED: passes with no kernel route at all prove their refused
    // overlay candidates through the private witness under their
    // own per-pass budget.
    assert_eq!(OVERLAY_SWEEP_WITNESS_QUERIES_PER_PASS_NO_ROUTE, 1024);
}

#[test]
fn sweep_witness_with_budget_caps_at_its_cap() {
    // RED: a budgeted sweep witness reports its cap for the window
    // and exhausts at it, never at the kernel-pass bound.
    let witness = KernelSweepWitness::new();
    assert_eq!(
        witness.queries_per_pass(),
        OVERLAY_SWEEP_WITNESS_QUERIES_PER_PASS
    );
    let held = overlay_held();
    let mut budget = CaptureWorkBudget::default();
    let file = File::open("/dev/null").unwrap();
    let key = ObjectKey {
        device: p11scope_manifest::maps::Device { major: 8, minor: 1 },
        inode: 7_101,
    };
    let mut witness = KernelSweepWitness::with_budget(2);
    assert_eq!(witness.queries_per_pass(), 2);
    witness.used = 2;
    let (queries_before, _) = witness_stats_for_test();
    let verdict = witness.prove(
        std::process::id(),
        &file,
        &held,
        key,
        &[(0x1000_0000, 0x1000_1000)],
        &mut budget,
    );
    assert_eq!(
        verdict,
        WitnessVerdict::Failed(WitnessFailure::BudgetExhausted)
    );
    let (queries_after, _) = witness_stats_for_test();
    assert_eq!(
        queries_before, queries_after,
        "an exhausted budgeted witness runs no query"
    );
}

#[test]
fn diagnosed_collection_work_skips_the_query_with_stage() {
    // A scoped-collection early-out is not a query (no stats), but
    // the refusal still names its stage in plain words.
    let held = overlay_held();
    let mut budget = CaptureWorkBudget::default();
    budget.set_collection_work(crate::discovery::scan::CollectionWork::new(|_| true));
    let file = File::open("/dev/null").unwrap();
    let (queries_before, _) = witness_stats_for_test();
    let outcome = prove_original_file_diagnosed(
        std::process::id(),
        &file,
        &held,
        ObjectKey {
            device: p11scope_manifest::maps::Device {
                major: 0,
                minor: 42,
            },
            inode: 7,
        },
        &[(0x7f00_0000, 0x7f00_1000)],
        &mut budget,
    );
    assert_eq!(
        outcome.verdict,
        WitnessVerdict::Failed(WitnessFailure::Unavailable)
    );
    let diagnosis = outcome
        .diagnosis
        .expect("an unavailable verdict carries its stage");
    assert_eq!(diagnosis.stage, WitnessStage::CollectionWork);
    let (queries_after, _) = witness_stats_for_test();
    assert_eq!(
        queries_before, queries_after,
        "a scoped-collection early-out is not a query"
    );
    assert_eq!(
        diagnosis.enriched_reason(),
        "original_file_unproven: kernel witness unavailable: \
             scoped collection deactivates the kernel proof"
    );
}

#[test]
fn diagnosed_spent_deadline_skips_the_query_with_stage() {
    // A query past the capture deadline never runs (no stats), and
    // the refusal names the spent deadline.
    let held = overlay_held();
    let mut budget = CaptureWorkBudget::default();
    budget.set_deadline(Some(0));
    let file = File::open("/dev/null").unwrap();
    let (queries_before, _) = witness_stats_for_test();
    let outcome = prove_original_file_diagnosed(
        std::process::id(),
        &file,
        &held,
        ObjectKey {
            device: p11scope_manifest::maps::Device {
                major: 0,
                minor: 42,
            },
            inode: 7,
        },
        &[(0x7f00_0000, 0x7f00_1000)],
        &mut budget,
    );
    assert_eq!(
        outcome.verdict,
        WitnessVerdict::Failed(WitnessFailure::Unavailable)
    );
    let diagnosis = outcome
        .diagnosis
        .expect("an unavailable verdict carries its stage");
    assert_eq!(diagnosis.stage, WitnessStage::DeadlineSpent);
    let (queries_after, _) = witness_stats_for_test();
    assert_eq!(
        queries_before, queries_after,
        "a spent-deadline early-out is not a query"
    );
}

#[test]
fn deny_maps_to_btf_stages() {
    // RED: the BTF selection deny keeps its label, never its raw detail.
    use crate::attach::identity_iter::KernelDeny;
    assert_eq!(
        diagnosis_for_deny(&KernelDeny::FixMissing).stage,
        WitnessStage::BtfFixMissing
    );
    assert_eq!(
        diagnosis_for_deny(&KernelDeny::NoTaskIterPidfd).stage,
        WitnessStage::BtfNoTaskIterPidfd
    );
    assert_eq!(
        diagnosis_for_deny(&KernelDeny::NoBtf("/sys/kernel/btf/vmlinux: gone".into())).stage,
        WitnessStage::BtfUnreadable
    );
}

#[test]
fn load_error_maps_to_object_stages() {
    // RED: the object-load failure names permission vs verifier vs a
    // missing program vs an unretainable fd.
    use crate::attach::identity_iter::LoadError;
    fn syscall_errno(errno: i32) -> LoadError {
        LoadError::Program(aya::programs::ProgramError::SyscallError(
            aya::sys::SyscallError {
                call: "bpf",
                io_error: std::io::Error::from_raw_os_error(errno),
            },
        ))
    }
    assert_eq!(
        diagnosis_for_load_error(&syscall_errno(libc::EPERM)).stage,
        WitnessStage::ObjectLoadPermission
    );
    assert_eq!(
        diagnosis_for_load_error(&syscall_errno(libc::EINVAL)).stage,
        WitnessStage::ObjectLoadFailed
    );
    assert_eq!(
        diagnosis_for_load_error(&LoadError::MissingProgram("p11_anchor_vma")).stage,
        WitnessStage::ObjectLoadMissingProgram
    );
    assert_eq!(
        diagnosis_for_load_error(&LoadError::FdClone(std::io::Error::other("clone"))).stage,
        WitnessStage::ObjectLoadFdRetain
    );
}

#[test]
fn probe_failure_maps_to_probe_stage_without_raw_detail() {
    // RED: the functional-probe failure names its stage tag; the raw
    // probe detail (paths, pids) never reaches the note.
    use crate::attach::identity_iter::ProbeError;
    use crate::discovery::kernel_identity::IdentityLoadFailure;
    let failed = IdentityLoadFailure::ProbeFailed(ProbeError {
        stage: "scope-write",
        detail: "SECRET-RAW-DETAIL".into(),
    });
    let diagnosis = diagnosis_for_identity_load_failure(&failed);
    assert_eq!(
        diagnosis.stage,
        WitnessStage::FunctionalProbe {
            stage: "scope-write"
        }
    );
    assert!(diagnosis.note().contains("scope-write"));
    assert!(
        !diagnosis.note().contains("SECRET-RAW-DETAIL"),
        "raw probe detail never leaks: {}",
        diagnosis.note()
    );
    let mismatch = IdentityLoadFailure::ProbeMismatch;
    assert_eq!(
        diagnosis_for_identity_load_failure(&mismatch).stage,
        WitnessStage::ProbeMismatch
    );
    let object = IdentityLoadFailure::ObjectLoad(
        crate::attach::identity_iter::LoadError::MissingProgram("p11_anchor_vma"),
    );
    assert_eq!(
        diagnosis_for_identity_load_failure(&object).stage,
        WitnessStage::ObjectLoadMissingProgram
    );
}

#[test]
fn every_stage_note_is_plain_words_under_the_canonical_prefix() {
    // RED: the whole diagnosis vocabulary, pinned exactly: every
    // enriched reason keeps the canonical prefix byte-identical and
    // appends one plain-words line (no pids, paths or addresses).
    let vocabulary: &[(WitnessStage, &str)] = &[
        (
            WitnessStage::CollectionWork,
            "scoped collection deactivates the kernel proof",
        ),
        (
            WitnessStage::DeadlineSpent,
            "capture deadline already reached",
        ),
        (
            WitnessStage::FdClone,
            "held file descriptor could not be duplicated",
        ),
        (
            WitnessStage::SessionLock,
            "witness session lock unavailable",
        ),
        (
            WitnessStage::BtfFixMissing,
            "kernel BTF lacks the task_vma mm member",
        ),
        (
            WitnessStage::BtfNoTaskIterPidfd,
            "kernel BTF has no task-iterator pidfd support",
        ),
        (WitnessStage::BtfUnreadable, "kernel BTF is unreadable"),
        (WitnessStage::BtfParse, "kernel BTF could not be parsed"),
        (WitnessStage::ProbeDir, "no exec-capable probe directory"),
        (
            WitnessStage::ObjectLoadPermission,
            "identity BPF load refused (permission)",
        ),
        (
            WitnessStage::ObjectLoadFailed,
            "identity BPF load failed (verifier or object)",
        ),
        (
            WitnessStage::ObjectLoadMissingProgram,
            "identity object lacks a required program",
        ),
        (
            WitnessStage::ObjectLoadFdRetain,
            "verified program fd could not be retained",
        ),
        (
            WitnessStage::FunctionalProbe {
                stage: "scope-write",
            },
            "kernel identity self-test failed at stage 'scope-write'",
        ),
        (
            WitnessStage::ProbeMismatch,
            "kernel identity self-test failed its checks",
        ),
        (
            WitnessStage::CaptureDeadline,
            "capture deadline reached before the run",
        ),
        (WitnessStage::FdCensus, "file-descriptor census unavailable"),
        (
            WitnessStage::AnchorOffer,
            "held file refused as witness anchor",
        ),
        (
            WitnessStage::AnchorReconcile,
            "witness anchor reservation failed",
        ),
        (
            WitnessStage::GenerationOverflow,
            "witness generation counter exhausted",
        ),
        (
            WitnessStage::ConfirmationLost,
            "kernel run lost before confirmation",
        ),
        (
            WitnessStage::TargetExited,
            "target process exited before confirmation",
        ),
        (
            WitnessStage::RangeUnproven,
            "kernel run left a refused range unproven",
        ),
        (WitnessStage::NoRefusedRange, "no refused range to prove"),
    ];
    for (stage, expected) in vocabulary {
        let diagnosis = WitnessDiagnosis { stage: *stage };
        assert_eq!(diagnosis.note(), *expected, "stage {stage:?}");
        let enriched = diagnosis.enriched_reason();
        assert!(
            enriched.starts_with(GAP_WITNESS_UNAVAILABLE),
            "the canonical prefix stays byte-identical: {enriched:?}"
        );
        assert_eq!(
            enriched,
            format!("{GAP_WITNESS_UNAVAILABLE}: {expected}"),
            "stage {stage:?}"
        );
        assert!(!enriched.contains('\n'), "one line: {enriched:?}");
    }
}

#[test]
fn log_line_names_stage_and_note() {
    // RED: the internal verdict line carries the machine token plus
    // the plain-words note; joins stay bare.
    let diagnosis = WitnessDiagnosis {
        stage: WitnessStage::FunctionalProbe {
            stage: "scope-write",
        },
    };
    assert_eq!(
        witness_log_line(
            WitnessVerdict::Failed(WitnessFailure::Unavailable),
            Some(diagnosis),
            3
        ),
        "p11scope: overlay-witness verdict=unavailable \
             stage=functional_probe:scope-write wall_ms=3 \
             note=\"kernel identity self-test failed at stage 'scope-write'\""
    );
    assert_eq!(
        witness_log_line(WitnessVerdict::SameFile, None, 12),
        "p11scope: overlay-witness verdict=same_file stage=- wall_ms=12"
    );
}

#[test]
fn unavailable_refusal_matches_the_whole_family() {
    // RED: retries and degraded-mode arms match the canonical reason
    // and every enriched one, nothing else.
    assert!(witness_unavailable_refusal(GAP_WITNESS_UNAVAILABLE));
    assert!(witness_unavailable_refusal(
        "original_file_unproven: kernel witness unavailable: \
             scoped collection deactivates the kernel proof"
    ));
    assert!(!witness_unavailable_refusal(GAP_WITNESS_REFUSED));
    assert!(!witness_unavailable_refusal(GAP_BUDGET_EXHAUSTED));
    assert!(!witness_unavailable_refusal(GAP_ANCHOR_BINDING_FAILED));
    assert!(!witness_unavailable_refusal(""));
    assert!(!witness_unavailable_refusal(ORIGINAL_FILE_UNPROVEN));
}

#[test]
fn unproven_confirmation_maps_to_confirm_stages() {
    // RED: a lost run, an exited target, an unproven range and an
    // empty range list fail closed at distinct stages.
    use crate::discovery::sweep_attribution::AttributionLoss;
    let range = (0x7f00_0000, 0x7f00_1000);
    let lost = Confirmation::Lost(AttributionLoss::MapFilesUnavailable, "gone".into());
    assert_eq!(
        stage_for_unproven_confirmation(&lost, &[range]),
        WitnessStage::ConfirmationLost
    );
    assert_eq!(
        stage_for_unproven_confirmation(&Confirmation::Exited, &[range]),
        WitnessStage::TargetExited
    );
    let mapped = BTreeMap::from([(range, RangeProof::Kernel(WITNESS_SINGLE_ANCHOR_SLOT))]);
    let gone = (0x7f00_1000, 0x7f00_2000);
    assert_eq!(
        stage_for_unproven_confirmation(&confirmed_with(mapped), &[range, gone]),
        WitnessStage::RangeUnproven
    );
    assert_eq!(
        stage_for_unproven_confirmation(&confirmed_with(BTreeMap::new()), &[]),
        WitnessStage::NoRefusedRange
    );
}

#[test]
fn overdue_run_carries_its_own_stage() {
    // An overdue target run refuses at the overdue stage whatever
    // the confirm shape is; any other unproven shape keeps its
    // confirm stage.
    use crate::discovery::sweep_attribution::AttributionLoss;
    let range = (0x7f00_0000, 0x7f00_1000);
    let lost = Confirmation::Lost(AttributionLoss::MapFilesUnavailable, "gone".into());
    assert_eq!(
        stage_for_witness_unavailable(true, &lost, &[range]),
        WitnessStage::TargetOverdue
    );
    assert_eq!(
        stage_for_witness_unavailable(true, &Confirmation::Exited, &[range]),
        WitnessStage::TargetOverdue
    );
    assert_eq!(
        stage_for_witness_unavailable(false, &lost, &[range]),
        WitnessStage::ConfirmationLost
    );
    assert_eq!(
        stage_for_witness_unavailable(false, &Confirmation::Exited, &[range]),
        WitnessStage::TargetExited
    );
    let diagnosis = WitnessDiagnosis {
        stage: WitnessStage::TargetOverdue,
    };
    assert_eq!(diagnosis.stage_token(), "target_overdue");
    assert_eq!(diagnosis.note(), "kernel run exceeded its deadline");
    assert_eq!(
        diagnosis.enriched_reason(),
        format!("{GAP_WITNESS_UNAVAILABLE}: kernel run exceeded its deadline")
    );
}

#[test]
fn stored_load_diagnosis_repeats_without_reloading() {
    // RED: a failed session load remembers its stage; later queries
    // fail fast with the same diagnosis instead of retrying.
    use std::cell::Cell;
    let calls = Cell::new(0u32);
    let mut guard = WitnessSession {
        session: None,
        generation: 0,
        unavailable: None,
    };
    let stub = WitnessDiagnosis {
        stage: WitnessStage::ProbeDir,
    };
    for _ in 0..2 {
        assert!(
            !ensure_session_loaded_with(&mut guard, || {
                calls.set(calls.get() + 1);
                Err(stub)
            }),
            "a failed load stays failed"
        );
    }
    assert_eq!(calls.get(), 1, "a failed load runs once, then fails fast");
    assert_eq!(
        guard.unavailable,
        Some(stub),
        "the fast path repeats the stored stage"
    );
}

#[test]
fn sweep_witness_budget_exhaustion_skips_the_run() {
    let held = overlay_held();
    let mut budget = CaptureWorkBudget::default();
    let file = File::open("/dev/null").unwrap();
    let key = ObjectKey {
        device: p11scope_manifest::maps::Device { major: 8, minor: 1 },
        inode: 7_101,
    };
    let mut witness = KernelSweepWitness::new();
    witness.used = OVERLAY_SWEEP_WITNESS_QUERIES_PER_PASS;
    let (queries_before, _) = witness_stats_for_test();
    let verdict = witness.prove(
        std::process::id(),
        &file,
        &held,
        key,
        &[(0x1000_0000, 0x1000_1000)],
        &mut budget,
    );
    assert_eq!(
        verdict,
        WitnessVerdict::Failed(WitnessFailure::BudgetExhausted)
    );
    assert_eq!(witness.used(), OVERLAY_SWEEP_WITNESS_QUERIES_PER_PASS);
    let (queries_after, _) = witness_stats_for_test();
    assert_eq!(
        queries_before, queries_after,
        "an exhausted sweep budget runs no query"
    );
}

#[test]
fn deadline_clock_failure_names_its_own_stage() {
    // RED: an unreadable monotonic clock is not a spent deadline —
    // the refusal names the clock, never "capture deadline reached".
    let now = Instant::now();
    assert_eq!(
        witness_deadline_with_clock(Some(1_000_000_000), None, now),
        Err(WitnessStage::DeadlineClock)
    );
}

#[test]
fn deadline_past_limit_stays_capture_deadline() {
    // A limit already behind the clock is still the spent deadline,
    // not the clock stage.
    let now = Instant::now();
    assert_eq!(
        witness_deadline_with_clock(Some(100), Some(200), now),
        Ok(None)
    );
}

#[test]
fn deadline_without_limit_keeps_the_500ms_ceiling() {
    // No capture deadline: the query keeps its own 500 ms ceiling,
    // and no clock reading is needed.
    let now = Instant::now();
    let deadline = witness_deadline_with_clock(None, None, now)
        .expect("no limit always computes a ceiling")
        .expect("the ceiling is in the future");
    assert_eq!(deadline, now + Duration::from_millis(500));
}

#[test]
fn deadline_clock_note_and_token_are_pinned() {
    // The new stage's machine token and plain-words note, pinned
    // exactly like the rest of the vocabulary.
    let diagnosis = WitnessDiagnosis {
        stage: WitnessStage::DeadlineClock,
    };
    assert_eq!(diagnosis.stage_token(), "deadline_clock");
    assert_eq!(diagnosis.note(), "capture deadline clock unreadable");
    assert_eq!(
        diagnosis.enriched_reason(),
        "original_file_unproven: kernel witness unavailable: \
             capture deadline clock unreadable"
    );
}
