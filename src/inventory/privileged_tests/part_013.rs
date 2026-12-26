
#[cfg(test)]
mod joint_ledger_parse_tests {
    //! Unit tests for the R1.6 ledger parsers (pure, no root): the exact
    //! population assertions rest on these, so their parsing is pinned
    //! here rather than trusted implicitly.
    use super::{
        JOINT_SOFT_FUNCTIONS,
        QuietExemption, ShedEdge, StoppedEdge, assert_quiet_twins_except,
        assert_quiet_twins_except_stopped, check_shed_edge,
        check_stopped_edge, count_disclosed_gaps, disclosed_scope_reason,
        exactness_diagnosis, joint_edges_fingerprint, joint_gaps_fingerprint,
        ledger_calls, ledger_semantic_split, ledger_stamp, system_joint_coordinator,
    };
    use std::collections::BTreeMap;

    #[test]
    fn calls_ledger_sums_per_function_and_totals() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let out = dir.path().join("b.out");
        std::fs::write(
            &out,
            "MAPPED cell=B pid=11 module=/tmp/soft-copy.so ino=7\n\
             READY cell=B pid=11 exe=/tmp/live-joint\n\
             CALLS cell=B pid=11 fn=C_Initialize n=1 bad=0\n\
             CALLS cell=B pid=11 fn=C_GetTokenInfo n=2 bad=0\n\
             CALLS cell=B pid=11 fn=C_Digest n=2 bad=1\n\
             DONE cell=B pid=11 gen=0 exe=/tmp/live-joint status=fail\n",
        )?;
        let (per_function, total, bad) = ledger_calls(&out)?;
        assert_eq!(per_function.get("C_Initialize"), Some(&1));
        assert_eq!(per_function.get("C_GetTokenInfo"), Some(&2));
        assert_eq!(per_function.get("C_Digest"), Some(&2));
        assert_eq!(total, 5);
        assert_eq!(bad, 1);
        Ok(())
    }

    #[test]
    fn calls_ledger_rejects_garbled_lines() {
        let dir = tempfile::tempdir().expect("scratch");
        let out = dir.path().join("g.out");
        std::fs::write(&out, "CALLS cell=B pid=11 fn=C_Digest n=many bad=0\n").expect("write");
        assert!(ledger_calls(&out).is_err());
    }

    #[test]
    fn stamps_read_the_first_prefix_match() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let out = dir.path().join("a.out");
        std::fs::write(
            &out,
            "READY cell=A pid=12 exe=/tmp/live-joint\n\
             HELD cell=A pid=12 fn=C_WaitForSlotEvent t=100\n\
             RETURNED cell=A pid=12 fn=C_WaitForSlotEvent t=200 rv=0\n",
        )?;
        assert_eq!(ledger_stamp(&out, "HELD ")?, 100);
        assert_eq!(ledger_stamp(&out, "RETURNED ")?, 200);
        assert!(ledger_stamp(&out, "MISSING ").is_err());
        Ok(())
    }

    /// Exactly the script's probed SoftHSM functions stay semantic except
    /// C_GetSlotList, which the capture catalog pins count-only (P4,
    /// owner 2026-10-29, moved C_Initialize to semantic as
    /// lifecycle::CRYPTOKI_INITIALIZE). If this catalog moves, every
    /// semantic-only population below (and the cells' exactness
    /// asserts) must be revisited.
    #[test]
    fn joint_soft_functions_pin_one_count_only() {
        let mut count_only = Vec::new();
        for name in JOINT_SOFT_FUNCTIONS {
            let descriptor = crate::kinds::descriptor(name)
                .unwrap_or_else(|| panic!("{name} leaves the capture catalog"));
            if descriptor == p11scope_ebpf_common::SlotSemantics::COUNT_ONLY {
                count_only.push(*name);
            }
        }
        assert_eq!(count_only, ["C_GetSlotList"]);
    }

    fn script_ledger(entries: &[(&str, u64)]) -> BTreeMap<String, u64> {
        entries
            .iter()
            .map(|(function, entered)| ((*function).to_string(), *entered))
            .collect()
    }

    /// The cells' exact semantic populations per script shape: the raw
    /// ledger total minus the count-only entered calls. Unknown names
    /// count as count-only (no descriptor, no slot, never observed).
    #[test]
    fn script_ledgers_split_semantic_from_count_only() {
        // Cell 1 B: the fixed script at --iters 2 over two token slots.
        let digest2 = script_ledger(&[
            ("C_Initialize", 1),
            ("C_GetSlotList", 1),
            ("C_GetTokenInfo", 2),
            ("C_OpenSession", 1),
            ("C_Login", 1),
            ("C_GenerateKey", 1),
            ("C_SignInit", 1),
            ("C_Sign", 1),
            ("C_DigestInit", 2),
            ("C_Digest", 2),
            ("C_Logout", 1),
            ("C_CloseSession", 1),
            ("C_Finalize", 1),
        ]);
        assert_eq!(digest2.values().sum::<u64>(), 16);
        assert_eq!(ledger_semantic_split(&digest2), (15, 1));
        // Cell 3 A / cell 2 E script: --iters 1 over two token slots.
        let digest1 = script_ledger(&[
            ("C_Initialize", 1),
            ("C_GetSlotList", 1),
            ("C_GetTokenInfo", 2),
            ("C_OpenSession", 1),
            ("C_Login", 1),
            ("C_GenerateKey", 1),
            ("C_SignInit", 1),
            ("C_Sign", 1),
            ("C_DigestInit", 1),
            ("C_Digest", 1),
            ("C_Logout", 1),
            ("C_CloseSession", 1),
            ("C_Finalize", 1),
        ]);
        assert_eq!(digest1.values().sum::<u64>(), 14);
        assert_eq!(ledger_semantic_split(&digest1), (13, 1));
        // Cell 2 E: the tallied gen-1 probe plus the --iters 1 script.
        let mut probe = digest1.clone();
        for function in ["C_Initialize", "C_GetSlotList", "C_Finalize"] {
            *probe.get_mut(function).expect("scripted call") += 1;
        }
        assert_eq!(probe.values().sum::<u64>(), 17);
        assert_eq!(ledger_semantic_split(&probe), (15, 2));
        // Cell 2 C: the absence subject's three calls.
        let absent = script_ledger(&[("C_Initialize", 1), ("C_GetSlotList", 1), ("C_Finalize", 1)]);
        assert_eq!(ledger_semantic_split(&absent), (2, 1));
        // The held pair (cells 1 A, 2 H/S): fully semantic.
        let held = script_ledger(&[("C_SignInit", 1), ("C_Sign", 1)]);
        assert_eq!(ledger_semantic_split(&held), (2, 0));
        // Unknown names are never observed.
        let strange = script_ledger(&[("C_Initialize", 1), ("C_Bogus", 3)]);
        assert_eq!(ledger_semantic_split(&strange), (1, 3));
    }

    /// The disclosed-gap counter matches the exact subject/reason/caller
    /// triple and nothing else.
    #[test]
    fn disclosed_gap_counter_matches_exact_triples() -> anyhow::Result<()> {
        use crate::discovery::caller_registry::{CallerId, RegistryGap};
        let mut coordinator = system_joint_coordinator(&[])?;
        let caller = CallerId(7);
        for _ in 0..2 {
            coordinator.registry_mut().record_gap(RegistryGap {
                caller: Some(caller),
                module: None,
                pid: None,
                subject: "semantic input refused".into(),
                reason: "slot".into(),
                budget: None,
                units: None,
            });
        }
        coordinator.registry_mut().record_gap(RegistryGap {
            caller: Some(CallerId(9)),
            module: None,
            pid: None,
            subject: "semantic input refused".into(),
            reason: "slot".into(),
            budget: None,
            units: None,
        });
        // Gaps stage until publication; the two identical rows share
        // one published row with two repeats.
        coordinator.registry_mut().publish();
        assert_eq!(coordinator.registry().gaps().len(), 2);
        assert_eq!(
            count_disclosed_gaps(&coordinator, "semantic input refused", "slot", Some(caller)),
            2
        );
        assert_eq!(
            count_disclosed_gaps(
                &coordinator,
                "semantic input refused",
                "slot",
                Some(CallerId(9))
            ),
            1
        );
        assert_eq!(
            count_disclosed_gaps(&coordinator, "semantic input refused", "slot", None),
            0
        );
        assert_eq!(
            count_disclosed_gaps(
                &coordinator,
                "semantic input refused",
                "custody",
                Some(caller)
            ),
            0
        );
        Ok(())
    }

    /// The idle fingerprints distinguish gap content and repeats, and
    /// cover edges: identical states fingerprint identically, any new
    /// gap row changes the fingerprint, and an edge-less coordinator
    /// fingerprints empty.
    #[test]
    fn idle_fingerprints_distinguish_gaps_and_cover_edges() -> anyhow::Result<()> {
        use crate::discovery::caller_registry::{CallerId, RegistryGap};
        let mut coordinator = system_joint_coordinator(&[])?;
        assert!(joint_edges_fingerprint(&coordinator).is_empty());
        let bare = joint_gaps_fingerprint(&mut coordinator);
        assert_eq!(bare, vec!["suppressed=0".to_string()]);
        let caller = CallerId(7);
        for _ in 0..2 {
            coordinator.registry_mut().record_gap(RegistryGap {
                caller: Some(caller),
                module: None,
                pid: None,
                subject: "semantic input refused".into(),
                reason: "slot".into(),
                budget: None,
                units: None,
            });
        }
        coordinator.registry_mut().publish();
        let gapped = joint_gaps_fingerprint(&mut coordinator);
        assert_ne!(gapped, bare);
        // One published row with two repeats, plus the suppressed line.
        assert_eq!(gapped.len(), 2);
        assert!(gapped.iter().any(|row| row.contains("x2")));
        // An unchanged state fingerprints identically.
        assert_eq!(joint_gaps_fingerprint(&mut coordinator), gapped);
        assert!(joint_edges_fingerprint(&coordinator).is_empty());
        Ok(())
    }

    /// The exemption asserts its population first: a missing disclosed
    /// population fails, and a present one is skipped by the quiet check
    /// while anything else loss-ish still fails.
    #[test]
    fn quiet_exemption_demands_its_gaps() -> anyhow::Result<()> {
        use crate::discovery::caller_registry::{CallerId, RegistryGap};
        let mut coordinator = system_joint_coordinator(&[])?;
        let caller = CallerId(7);
        let exemption = QuietExemption {
            subject: "semantic input refused",
            reason: "slot",
            caller: Some(caller),
            min: 2,
            max: Some(2),
        };
        assert!(assert_quiet_twins_except(&coordinator, "t", &[exemption]).is_err());
        for _ in 0..2 {
            coordinator.registry_mut().record_gap(RegistryGap {
                caller: Some(caller),
                module: None,
                pid: None,
                subject: "semantic input refused".into(),
                reason: "slot".into(),
                budget: None,
                units: None,
            });
        }
        coordinator.registry_mut().publish();
        let exemption = QuietExemption {
            subject: "semantic input refused",
            reason: "slot",
            caller: Some(caller),
            min: 2,
            max: Some(2),
        };
        assert!(assert_quiet_twins_except(&coordinator, "t", &[exemption]).is_ok());
        coordinator.registry_mut().record_gap(RegistryGap {
            caller: None,
            module: None,
            pid: None,
            subject: "semantic calls unrouted".into(),
            reason: "1 calls shed without a route (pending=1)".into(),
            budget: None,
            units: None,
        });
        coordinator.registry_mut().publish();
        let exemption = QuietExemption {
            subject: "semantic input refused",
            reason: "slot",
            caller: Some(caller),
            min: 2,
            max: Some(2),
        };
        assert!(assert_quiet_twins_except(&coordinator, "t", &[exemption]).is_ok());
        coordinator.registry_mut().record_gap(RegistryGap {
            caller: None,
            module: None,
            pid: None,
            subject: "semantic calls lost".into(),
            reason: "loss".into(),
            budget: None,
            units: None,
        });
        coordinator.registry_mut().publish();
        let exemption = QuietExemption {
            subject: "semantic input refused",
            reason: "slot",
            caller: Some(caller),
            min: 2,
            max: Some(2),
        };
        assert!(assert_quiet_twins_except(&coordinator, "t", &[exemption]).is_err());
        Ok(())
    }

    /// The stopped-edge verdict accepts exactly the lane stop's disclosure
    /// over the pre-stop count, and nothing else: every failure twin
    /// (not lossy, a non-stop loss, an extra reason, a changed count,
    /// historical-only returns, saturation, a stray `NoCalls`) fails.
    #[test]
    fn stopped_edge_accepts_only_the_stop_disclosure() {
        use crate::discovery::caller_registry::instance_input::InstanceReason::{
            CaptureStopped, NoCalls, OutOfOrderReturn, SemanticLoss,
        };
        use crate::discovery::caller_registry::{CallerId, ModuleId};
        use std::collections::BTreeSet;
        let edge = StoppedEdge {
            caller: CallerId(7),
            module: ModuleId(0),
            api_returns: Some(12),
        };
        let stop = BTreeSet::from([SemanticLoss, CaptureStopped]);
        assert!(check_stopped_edge(&edge, true, &stop, Some(12), 0, false).is_ok());
        assert!(check_stopped_edge(&edge, false, &stop, Some(12), 0, false).is_err());
        let loss_only = BTreeSet::from([SemanticLoss]);
        assert!(check_stopped_edge(&edge, true, &loss_only, Some(12), 0, false).is_err());
        let cause_only = BTreeSet::from([CaptureStopped]);
        assert!(check_stopped_edge(&edge, true, &cause_only, Some(12), 0, false).is_err());
        let extra = BTreeSet::from([SemanticLoss, CaptureStopped, OutOfOrderReturn]);
        assert!(check_stopped_edge(&edge, true, &extra, Some(12), 0, false).is_err());
        assert!(check_stopped_edge(&edge, true, &stop, Some(11), 0, false).is_err());
        assert!(check_stopped_edge(&edge, true, &stop, Some(13), 0, false).is_err());
        assert!(check_stopped_edge(&edge, true, &stop, None, 0, false).is_err());
        assert!(check_stopped_edge(&edge, true, &stop, Some(12), 1, false).is_err());
        assert!(check_stopped_edge(&edge, true, &stop, Some(12), 0, true).is_err());
        let stray = BTreeSet::from([NoCalls, SemanticLoss, CaptureStopped]);
        assert!(check_stopped_edge(&edge, true, &stray, Some(12), 0, false).is_err());
        // An edge that attributed nothing before the stop keeps NoCalls.
        let silent = StoppedEdge {
            api_returns: None,
            ..edge
        };
        assert!(check_stopped_edge(&silent, true, &stray, None, 0, false).is_ok());
        assert!(check_stopped_edge(&silent, true, &stop, None, 0, false).is_err());
        assert!(check_stopped_edge(&silent, true, &stray, Some(1), 0, false).is_err());
    }

    /// A named stopped edge must exist: the stopped variant fails on a
    /// coordinator without it, while the plain check (no stopped edges)
    /// passes on the same coordinator.
    #[test]
    fn stopped_edge_must_exist() -> anyhow::Result<()> {
        use crate::discovery::caller_registry::{CallerId, ModuleId};
        let coordinator = system_joint_coordinator(&[])?;
        assert!(assert_quiet_twins_except(&coordinator, "t", &[]).is_ok());
        assert!(assert_quiet_twins_except_stopped(&coordinator, "t", &[], &[], &[]).is_ok());
        let edge = StoppedEdge {
            caller: CallerId(7),
            module: ModuleId(0),
            api_returns: Some(12),
        };
        assert!(assert_quiet_twins_except_stopped(&coordinator, "t", &[], &[edge], &[]).is_err());
        Ok(())
    }

    /// The shed-edge verdict accepts exactly the fault-era shed disclosure
    /// over the checkpoint count, and nothing else: every failure twin
    /// (not lossy, a non-shed loss, an extra reason, a changed count,
    /// historical-only returns, saturation, a stray `NoCalls`) fails.
    #[test]
    fn shed_edge_accepts_only_the_shed_disclosure() {
        use crate::discovery::caller_registry::instance_input::InstanceReason::{
            CaptureStopped, NoCalls, OutOfOrderReturn, SemanticLoss,
        };
        use crate::discovery::caller_registry::{CallerId, ModuleId};
        use std::collections::BTreeSet;
        let edge = ShedEdge {
            caller: CallerId(7),
            module: ModuleId(0),
            api_returns: Some(12),
        };
        let shed = BTreeSet::from([SemanticLoss]);
        assert!(check_shed_edge(&edge, true, &shed, Some(12), 0, false).is_ok());
        assert!(check_shed_edge(&edge, false, &shed, Some(12), 0, false).is_err());
        let stop = BTreeSet::from([SemanticLoss, CaptureStopped]);
        assert!(check_shed_edge(&edge, true, &stop, Some(12), 0, false).is_err());
        let extra = BTreeSet::from([SemanticLoss, OutOfOrderReturn]);
        assert!(check_shed_edge(&edge, true, &extra, Some(12), 0, false).is_err());
        let empty: BTreeSet<crate::discovery::caller_registry::instance_input::InstanceReason> =
            BTreeSet::new();
        assert!(check_shed_edge(&edge, true, &empty, Some(12), 0, false).is_err());
        assert!(check_shed_edge(&edge, true, &shed, Some(11), 0, false).is_err());
        assert!(check_shed_edge(&edge, true, &shed, Some(13), 0, false).is_err());
        assert!(check_shed_edge(&edge, true, &shed, None, 0, false).is_err());
        assert!(check_shed_edge(&edge, true, &shed, Some(12), 1, false).is_err());
        assert!(check_shed_edge(&edge, true, &shed, Some(12), 0, true).is_err());
        let stray = BTreeSet::from([NoCalls, SemanticLoss]);
        assert!(check_shed_edge(&edge, true, &stray, Some(12), 0, false).is_err());
        // An edge that attributed nothing keeps NoCalls.
        let silent = ShedEdge {
            api_returns: None,
            ..edge
        };
        assert!(check_shed_edge(&silent, true, &stray, None, 0, false).is_ok());
        assert!(check_shed_edge(&silent, true, &shed, None, 0, false).is_err());
        assert!(check_shed_edge(&silent, true, &stray, Some(1), 0, false).is_err());
    }

    /// A named shed edge must exist: the shed variant fails on a
    /// coordinator without it, while the plain check (no shed edges)
    /// passes on the same coordinator.
    #[test]
    fn shed_edge_must_exist() -> anyhow::Result<()> {
        use crate::discovery::caller_registry::{CallerId, ModuleId};
        let coordinator = system_joint_coordinator(&[])?;
        assert!(assert_quiet_twins_except(&coordinator, "t", &[]).is_ok());
        assert!(assert_quiet_twins_except_stopped(&coordinator, "t", &[], &[], &[]).is_ok());
        let edge = ShedEdge {
            caller: CallerId(7),
            module: ModuleId(0),
            api_returns: Some(12),
        };
        assert!(assert_quiet_twins_except_stopped(&coordinator, "t", &[], &[], &[edge]).is_err());
        Ok(())
    }

    /// The quiet loss twins judge gap labels, never bare file paths: a
    /// hint gap whose subject is a `.so` under a temp dir containing
    /// "loss" passes, while a real loss label still fails — a loss
    /// subject, a label with an embedded path, and a loss reason on a
    /// path subject alike.
    #[test]
    fn quiet_twins_ignore_file_path_subjects_but_keep_loss_labels() -> anyhow::Result<()> {
        use crate::discovery::caller_registry::{CallerId, RegistryGap};
        let check_for = |caller: Option<CallerId>, subject: &str, reason: &str| {
            let mut coordinator = system_joint_coordinator(&[])?;
            coordinator.registry_mut().record_gap(RegistryGap {
                caller,
                module: None,
                pid: Some(1),
                subject: subject.into(),
                reason: reason.into(),
                budget: None,
                units: None,
            });
            coordinator.registry_mut().publish();
            assert_quiet_twins_except_stopped(&coordinator, "t", &[], &[], &[])
        };
        let check = |subject: &str, reason: &str| -> anyhow::Result<()> {
            check_for(Some(CallerId(0)), subject, reason)
        };
        assert!(
            check(
                "/var/tmp/p11scope-ws-tmp/h3loss/live-joint-held.so",
                crate::discovery::scan::HINT_NOT_MAPPED_REASON,
            )
            .is_ok(),
            "a bare path subject is not a label"
        );
        assert!(
            check("semantic capture loss", "test probe").is_err(),
            "a loss label still fails"
        );
        for subject in crate::discovery::engine::inventory_coordinator::LOST_CALL_SUBJECTS {
            assert!(
                check_for(None, subject, "pid 1: 2 calls").is_err(),
                "{subject}: calls without a process fail a quiet cell"
            );
            assert!(
                check(subject, "pid 1: 2 calls").is_ok(),
                "{subject}: calls with their caller do not"
            );
        }
        assert!(
            check(
                "semantic provider file /var/tmp/p11scope-ws-tmp/x.so admission refused",
                "mapping_incomplete",
            )
            .is_err(),
            "a label with an embedded path still fails"
        );
        assert!(
            check(
                "/var/tmp/p11scope-ws-tmp/h3loss/live-joint-held.so",
                "native capture lifecycle evidence loss",
            )
            .is_err(),
            "a loss reason still fails on a path subject"
        );
        Ok(())
    }

    /// The failure diagnosis names the missing edge, every gap, and each
    /// ledger function's verdict without root or a live lane.
    #[test]
    fn exactness_diagnosis_names_edge_gaps_and_verdicts() -> anyhow::Result<()> {
        use crate::discovery::caller_registry::{CallerId, RegistryGap};
        let mut coordinator = system_joint_coordinator(&[])?;
        coordinator.registry_mut().record_gap(RegistryGap {
            caller: Some(CallerId(7)),
            module: None,
            pid: None,
            subject: "semantic input refused".into(),
            reason: "slot".into(),
            budget: None,
            units: None,
        });
        coordinator.registry_mut().publish();
        let ledger = script_ledger(&[("C_Initialize", 1), ("C_Sign", 2)]);
        let lines = exactness_diagnosis(&coordinator, 999, "soft-copy.so", &ledger).join("\n");
        assert!(lines.contains("caller never admitted"), "{lines}");
        assert!(lines.contains("semantic input refused"), "{lines}");
        assert!(
            lines.contains("fn=C_Initialize entered=1 semantic"),
            "{lines}"
        );
        assert!(lines.contains("fn=C_Sign entered=2 semantic"), "{lines}");
        assert!(lines.contains("h3 takes="), "{lines}");
        Ok(())
    }

    /// The scope-reason reader demands exactly one published row for
    /// the subject: a missing or ambiguous disclosure fails instead
    /// of silently picking a reason.
    #[test]
    fn scope_reason_demands_one_disclosed_row() -> anyhow::Result<()> {
        use crate::discovery::caller_registry::{CallerId, RegistryGap};
        let mut coordinator = system_joint_coordinator(&[])?;
        assert!(disclosed_scope_reason(&coordinator, "selected promotion refused").is_err());
        coordinator.registry_mut().record_gap(RegistryGap {
            caller: None,
            module: None,
            pid: None,
            subject: "selected promotion refused".into(),
            reason: "view expired".into(),
            budget: None,
            units: None,
        });
        coordinator.registry_mut().publish();
        assert_eq!(
            disclosed_scope_reason(&coordinator, "selected promotion refused")?,
            "view expired"
        );
        coordinator.registry_mut().record_gap(RegistryGap {
            caller: Some(CallerId(3)),
            module: None,
            pid: None,
            subject: "selected promotion refused".into(),
            reason: "manifest unavailable".into(),
            budget: None,
            units: None,
        });
        coordinator.registry_mut().publish();
        assert!(disclosed_scope_reason(&coordinator, "selected promotion refused").is_err());
        Ok(())
    }

    /// A caller-less scope gap (the promotion refusal) is exempted by
    /// its exact triple like any disclosed population: missing fails,
    /// present skips.
    #[test]
    fn quiet_exemption_excuses_callerless_scope_gap() -> anyhow::Result<()> {
        use crate::discovery::caller_registry::RegistryGap;
        let mut coordinator = system_joint_coordinator(&[])?;
        let exemption = QuietExemption {
            subject: "selected promotion refused",
            reason: "view expired",
            caller: None,
            min: 1,
            max: Some(1),
        };
        assert!(assert_quiet_twins_except(&coordinator, "t", &[exemption]).is_err());
        coordinator.registry_mut().record_gap(RegistryGap {
            caller: None,
            module: None,
            pid: None,
            subject: "selected promotion refused".into(),
            reason: "view expired".into(),
            budget: None,
            units: None,
        });
        coordinator.registry_mut().publish();
        let exemption = QuietExemption {
            subject: "selected promotion refused",
            reason: "view expired",
            caller: None,
            min: 1,
            max: Some(1),
        };
        assert!(assert_quiet_twins_except(&coordinator, "t", &[exemption]).is_ok());
        Ok(())
    }
}

use crate::inventory_promotion::{CaptureId, PromotionEnd, PromotionPair, RequestId};

fn has_gap(coordinator: &InventoryCoordinator<OsProcessSource>, subject: &str) -> bool {
    coordinator
        .registry()
        .gaps()
        .iter()
        .any(|gap| gap.subject == subject)
}

/// Committed gaps plus staged ones: the wind-down records its
/// disclosures staged, visible in `gaps()` only after the next
/// registry publish. Accepting staged here is sound because the
/// qb quiet pins prove the same gaps committed later.
fn has_gap_staged_or_committed(
    coordinator: &InventoryCoordinator<OsProcessSource>,
    subject: &str,
) -> bool {
    has_gap(coordinator, subject)
        || coordinator
            .registry()
            .staged_scope_gaps_for_test()
            .iter()
            .any(|(staged, _)| staged == subject)
}

/// Reasons of the retained-S1 birth disclosures. With the object-journal
/// marker wired, an observed-call birth installs a Joint feed instead of
/// disclosing its native refusal here.
fn joint_birth_gap_reasons(coordinator: &InventoryCoordinator<OsProcessSource>) -> Vec<String> {
    coordinator
        .registry()
        .gaps()
        .iter()
        .filter(|gap| gap.subject == "Joint birth unavailable; retained S1")
        .map(|gap| gap.reason.clone())
        .collect()
}

/// Pin the wired marker after a publish: no observed-call birth may
/// disclose RowUnreadable (the unwired-marker refusal), so the cells'
/// Joint assertions below run against installed feeds.
fn ensure_joint_birth_marker_wired(
    coordinator: &InventoryCoordinator<OsProcessSource>,
    tag: &str,
) -> Result<()> {
    let gaps = joint_birth_gap_reasons(coordinator);
    eprintln!("JOINT_R16 {tag}-births gaps={gaps:?}");
    ensure!(
        !gaps
            .iter()
            .any(|reason| reason == "joint_birth_native_RowUnreadable"),
        "{tag}: an observed-call birth disclosed the unwired marker: {gaps:?}"
    );
    Ok(())
}

/// The semantic-edge census: (pid, module path) pairs. Owner pids resolve
/// through the adapter records (live and retired); unknown callers print
/// numerically.
fn joint_edge_census(coordinator: &InventoryCoordinator<OsProcessSource>) -> Vec<(u32, String)> {
    let mut census = Vec::new();
    for record in coordinator.registry().instance_semantic_edges() {
        let pid = coordinator
            .adapter()
            .records()
            .find(|caller| caller.id == record.caller)
            .map(|caller| caller.pid)
            .unwrap_or(u32::MAX);
        let path = coordinator
            .registry()
            .module(record.module)
            .map(|module| module.paths.iter().next().cloned().unwrap_or_default())
            .unwrap_or_default();
        census.push((pid, path));
    }
    census.sort();
    census
}
