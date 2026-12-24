#[cfg(test)]
mod joint_quiet_gate_tests {
    //! Unit tests for the joint quiet gate (pure, no root): which rows of
    //! unrelated processes it excuses, and that it never excuses a member.
    use super::{
        CALLERLESS_AMBIENT_GAP_SUBJECTS, ControlledMember, DeclaredLoss, QuietExemption, QuietGateRefusal, assert_quiet_twins_except,
        check_join_refusals_against_members, controlled_member, joint_quiet_gate::{self, QuietGateSpec},
        system_joint_coordinator,
    };

    /// The ambient subject list is exactly the three caller-less gap
    /// subjects the joint quiet gates may excuse: widening it excuses
    /// more (fail-open), narrowing it breaks the ambient cells. Both
    /// directions fail here, not in a live gate.
    #[test]
    fn callerless_ambient_gap_subjects_are_exactly_the_three_listed() {
        assert_eq!(
            CALLERLESS_AMBIENT_GAP_SUBJECTS,
            &[
                "semantic calls unrouted",
                "semantic scan refused",
                "caller generation join refused",
            ],
        );
    }

    /// A caller-less join-refused gap (ambient churn on a busy host) is
    /// excused by the fused gate: the token carries exactly the
    /// observed triple, and the quiet stage passes with the min:1
    /// exemption the cells push. The typed refusal behind the row
    /// names a non-member, so the member check passes.
    #[test]
    fn callerless_join_refused_gap_is_excused_when_observed() -> anyhow::Result<()> {
        use crate::discovery::caller_registry::{CallerId, RegistryGap};
        use crate::discovery::sweep_attribution::AttributionLoss;
        assert!(
            CALLERLESS_AMBIENT_GAP_SUBJECTS.contains(&"caller generation join refused"),
            "the ambient list owns the join-refused subject"
        );
        let mut coordinator = system_joint_coordinator(&[])?;
        let reason = "members whose collected generation is not the admitted caller incarnation \
             were not projected (their edges read uncertain): 1 exec_changed";
        coordinator.registry_mut().record_gap(RegistryGap {
            caller: None,
            module: None,
            pid: None,
            subject: "caller generation join refused".into(),
            reason: reason.into(),
            budget: None,
            units: None,
        });
        coordinator.record_join_refusal_for_test(CallerId(99), AttributionLoss::ExecChanged);
        coordinator.registry_mut().publish();
        // The plant names an unknown caller (pid 0, every side
        // unknown), ambient against any real member.
        let spec = QuietGateSpec {
            tag: "t",
            base: Vec::new(),
            members: vec![
                ControlledMember {
                    pid: 1001,
                    start_time: Some(7001),
                },
                ControlledMember {
                    pid: 1002,
                    start_time: Some(7002),
                },
            ],
            declared: Vec::new(),
            stopped: Vec::new(),
            shed: Vec::new(),
        };
        let passed = joint_quiet_gate::assert(&mut coordinator, &spec)?;
        assert_eq!(
            passed.exemptions,
            [(
                "caller generation join refused".to_string(),
                reason.to_string()
            )],
            "the gate reports exactly the observed triple"
        );
        Ok(())
    }

    /// The join-refused exemption demands its gap: without an observed
    /// row the quiet gate still fails, so quiet hosts keep the exact
    /// closed-world check.
    #[test]
    fn callerless_join_refused_exemption_demands_its_gap() -> anyhow::Result<()> {
        let coordinator = system_joint_coordinator(&[])?;
        let exemption = QuietExemption {
            subject: "caller generation join refused",
            reason: "members whose collected generation is not the admitted caller incarnation \
             were not projected (their edges read uncertain): 1 exec_changed",
            caller: None,
            min: 1,
            max: None,
        };
        assert!(assert_quiet_twins_except(&coordinator, "t", &[exemption]).is_err());
        Ok(())
    }

    /// A member-pinned refusal still fails beside an excused
    /// caller-less join-refused gap: the ambient exemption excuses
    /// only caller-less rows, never a member regression.
    #[test]
    fn member_pinned_refusal_still_fails_beside_excused_join_refused_gap() -> anyhow::Result<()> {
        use crate::discovery::caller_registry::{CallerId, RegistryGap};
        use crate::discovery::sweep_attribution::AttributionLoss;
        let mut coordinator = system_joint_coordinator(&[])?;
        let reason = "members whose collected generation is not the admitted caller incarnation \
             were not projected (their edges read uncertain): 1 exec_changed";
        coordinator.registry_mut().record_gap(RegistryGap {
            caller: None,
            module: None,
            pid: None,
            subject: "caller generation join refused".into(),
            reason: reason.into(),
            budget: None,
            units: None,
        });
        let caller = CallerId(7);
        coordinator.registry_mut().record_gap(RegistryGap {
            caller: Some(caller),
            module: None,
            pid: None,
            subject: "semantic input refused".into(),
            reason: "slot".into(),
            budget: None,
            units: None,
        });
        coordinator.record_join_refusal_for_test(CallerId(99), AttributionLoss::ExecChanged);
        coordinator.registry_mut().publish();
        // The plant names an unknown caller (pid 0), ambient against
        // the hand-held members; the pinned row still fails below.
        let spec = QuietGateSpec {
            tag: "t",
            base: Vec::new(),
            members: vec![
                ControlledMember {
                    pid: 1001,
                    start_time: Some(7001),
                },
                ControlledMember {
                    pid: 1002,
                    start_time: Some(7002),
                },
            ],
            declared: Vec::new(),
            stopped: Vec::new(),
            shed: Vec::new(),
        };
        let error = joint_quiet_gate::assert(&mut coordinator, &spec)
            .expect_err("the pinned row fails the gate");
        assert!(
            error.downcast_ref::<QuietGateRefusal>().is_none(),
            "the member check passes; the quiet stage fails the pinned row"
        );
        Ok(())
    }

    /// A caller-pinned row never enters the observed exemption set,
    /// even when its subject is ambient-listed: production files
    /// these aggregates caller-less, so a pinned one is not the
    /// ambient shape. The twin excuses the pinned row through the
    /// spec base instead, so the gate passes and the token's empty
    /// exemption list proves the observed path skipped it.
    #[test]
    fn caller_pinned_ambient_subject_row_skipped_from_observed() -> anyhow::Result<()> {
        use crate::discovery::caller_registry::{CallerId, RegistryGap};
        use crate::discovery::sweep_attribution::AttributionLoss;
        let mut coordinator = system_joint_coordinator(&[])?;
        let reason = "members whose collected generation is not the admitted caller incarnation \\
             were not projected (their edges read uncertain): 1 exec_changed";
        coordinator.registry_mut().record_gap(RegistryGap {
            caller: Some(CallerId(7)),
            module: None,
            pid: None,
            subject: "caller generation join refused".into(),
            reason: reason.into(),
            budget: None,
            units: None,
        });
        coordinator.record_join_refusal_for_test(CallerId(99), AttributionLoss::ExecChanged);
        coordinator.registry_mut().publish();
        // The plant names an unknown caller (pid 0), ambient against
        // the hand-held members; the pinned row is excused through
        // the base, so the token proves the observed path skipped it.
        let spec = QuietGateSpec {
            tag: "t",
            base: vec![QuietExemption {
                subject: "caller generation join refused",
                reason,
                caller: Some(CallerId(7)),
                min: 1,
                max: None,
            }],
            members: vec![
                ControlledMember {
                    pid: 1001,
                    start_time: Some(7001),
                },
                ControlledMember {
                    pid: 1002,
                    start_time: Some(7002),
                },
            ],
            declared: Vec::new(),
            stopped: Vec::new(),
            shed: Vec::new(),
        };
        let passed = joint_quiet_gate::assert(&mut coordinator, &spec)?;
        assert_eq!(
            passed.exemptions,
            Vec::<(String, String)>::new(),
            "the observed path excuses no caller-pinned row"
        );
        Ok(())
    }

    /// F1 adverse twin (r16-q2 shape): a controlled member contributing
    /// to the join-refused aggregate fails the exemption check, even
    /// though the aggregate row itself is ambient-listed. This is the
    /// hole the quiet-gate exemption used to hide: the row carries no
    /// caller, so only the typed per-caller refusals can fail it.
    #[test]
    fn join_refused_aggregate_with_member_refusal_fails_q2() -> anyhow::Result<()> {
        use crate::discovery::caller_registry::{ImageAuthority, RegistryGap};
        use crate::discovery::sweep_attribution::AttributionLoss;
        let mut coordinator = system_joint_coordinator(&[])?;
        coordinator.registry_mut().record_gap(RegistryGap {
            caller: None,
            module: None,
            pid: None,
            subject: "caller generation join refused".into(),
            reason: "members whose collected generation is not the admitted caller incarnation \
                 were not projected (their edges read uncertain): 1 generation_changed"
                .into(),
            budget: None,
            units: None,
        });
        // The member is a live admission (the test's own pid); the
        // plant against its caller touches its generation.
        let pid = std::process::id();
        let caller = coordinator
            .adapter_mut()
            .admit(pid, ImageAuthority::ScanPinned, 100)?;
        let member = controlled_member(&coordinator, pid)?;
        coordinator.record_join_refusal_for_test(caller, AttributionLoss::GenerationChanged);
        coordinator.registry_mut().publish();
        let spec = QuietGateSpec {
            tag: "t",
            base: Vec::new(),
            members: vec![member],
            declared: Vec::new(),
            stopped: Vec::new(),
            shed: Vec::new(),
        };
        let error = joint_quiet_gate::assert(&mut coordinator, &spec)
            .expect_err("a member refusal in the aggregate fails the q2 check");
        assert_eq!(
            error.downcast_ref::<QuietGateRefusal>(),
            Some(&QuietGateRefusal::MemberJoinRefusal {
                pid,
                loss: AttributionLoss::GenerationChanged,
            }),
            "the q2 check fails with the typed member refusal"
        );
        Ok(())
    }

    /// F1 adverse twin (r16c-qb shape): a member refusal hiding among
    /// ambient refusals still fails. The aggregate reason folds every
    /// kind together, so the check reads the typed refusals, not the
    /// row text.
    #[test]
    fn join_refused_aggregate_with_member_refusal_fails_qb() -> anyhow::Result<()> {
        use crate::discovery::caller_registry::{CallerId, ImageAuthority, RegistryGap};
        use crate::discovery::sweep_attribution::AttributionLoss;
        let mut coordinator = system_joint_coordinator(&[])?;
        coordinator.registry_mut().record_gap(RegistryGap {
            caller: None,
            module: None,
            pid: None,
            subject: "caller generation join refused".into(),
            reason: "members whose collected generation is not the admitted caller incarnation \
                 were not projected (their edges read uncertain): 1 confirm_unreadable, 1 exec_changed"
                .into(),
            budget: None,
            units: None,
        });
        // The member is a live admission (the test's own pid); its
        // plant touches while the unknown-caller plant stays ambient.
        let pid = std::process::id();
        let caller = coordinator
            .adapter_mut()
            .admit(pid, ImageAuthority::ScanPinned, 100)?;
        let member = controlled_member(&coordinator, pid)?;
        coordinator.record_join_refusal_for_test(CallerId(99), AttributionLoss::ExecChanged);
        coordinator.record_join_refusal_for_test(caller, AttributionLoss::ConfirmUnreadable);
        coordinator.registry_mut().publish();
        let spec = QuietGateSpec {
            tag: "t",
            base: Vec::new(),
            members: vec![member],
            declared: Vec::new(),
            stopped: Vec::new(),
            shed: Vec::new(),
        };
        let error = joint_quiet_gate::assert(&mut coordinator, &spec)
            .expect_err("a member refusal among ambient refusals fails the qb check");
        assert_eq!(
            error.downcast_ref::<QuietGateRefusal>(),
            Some(&QuietGateRefusal::MemberJoinRefusal {
                pid,
                loss: AttributionLoss::ConfirmUnreadable,
            }),
            "the qb check fails with the typed member refusal"
        );
        Ok(())
    }

    /// F1 declared-loss twin (r16b-q3 shape): the scenario's declared
    /// member loss (E execs, so its ExecChanged refusal is expected)
    /// is excused by exact (caller, loss) match beside ambient churn.
    #[test]
    fn join_refused_aggregate_with_declared_loss_passes_q3() -> anyhow::Result<()> {
        use crate::discovery::caller_registry::{CallerId, ImageAuthority, RegistryGap};
        use crate::discovery::sweep_attribution::AttributionLoss;
        let mut coordinator = system_joint_coordinator(&[])?;
        let reason = "members whose collected generation is not the admitted caller incarnation \
             were not projected (their edges read uncertain): 2 exec_changed";
        coordinator.registry_mut().record_gap(RegistryGap {
            caller: None,
            module: None,
            pid: None,
            subject: "caller generation join refused".into(),
            reason: reason.into(),
            budget: None,
            units: None,
        });
        // The member is a live admission (the test's own pid) with
        // its caller declared; the unknown-caller plant stays ambient.
        let pid = std::process::id();
        let caller = coordinator
            .adapter_mut()
            .admit(pid, ImageAuthority::ScanPinned, 100)?;
        let member = controlled_member(&coordinator, pid)?;
        let spec = QuietGateSpec {
            tag: "t",
            base: Vec::new(),
            members: vec![member],
            declared: vec![DeclaredLoss {
                member,
                loss: AttributionLoss::ExecChanged,
                incarnations: vec![caller],
            }],
            stopped: Vec::new(),
            shed: Vec::new(),
        };
        coordinator.record_join_refusal_for_test(CallerId(99), AttributionLoss::ExecChanged);
        coordinator.record_join_refusal_for_test(caller, AttributionLoss::ExecChanged);
        coordinator.registry_mut().publish();
        let passed = joint_quiet_gate::assert(&mut coordinator, &spec)?;
        assert_eq!(
            passed.exemptions,
            [(
                "caller generation join refused".to_string(),
                reason.to_string()
            )],
            "the declared member loss is excused with the ambient row"
        );
        Ok(())
    }

    /// F1 adverse twin (r16b-q3 shape): an undeclared member refusal
    /// fails even when a declared loss is present, and a member
    /// refusing with a different loss than declared fails too: the
    /// declaration excuses exactly its pair.
    #[test]
    fn join_refused_aggregate_with_undeclared_member_fails_q3() -> anyhow::Result<()> {
        use crate::discovery::caller_registry::{ImageAuthority, RegistryGap};
        use crate::discovery::sweep_attribution::AttributionLoss;
        let mut coordinator = system_joint_coordinator(&[])?;
        coordinator.registry_mut().record_gap(RegistryGap {
            caller: None,
            module: None,
            pid: None,
            subject: "caller generation join refused".into(),
            reason: "members whose collected generation is not the admitted caller incarnation \
                 were not projected (their edges read uncertain): 1 exec_changed, 1 generation_changed"
                .into(),
            budget: None,
            units: None,
        });
        // One member (the test's own pid) across two incarnations: the
        // declared first is excused, the undeclared second fails.
        let pid = std::process::id();
        let first = coordinator
            .adapter_mut()
            .admit(pid, ImageAuthority::ScanPinned, 100)?;
        let (_, _) = coordinator
            .adapter_mut()
            .retire_for_exec_handoff(first, 200)
            .expect("the live caller retires with its pin");
        let second = coordinator
            .adapter_mut()
            .admit(pid, ImageAuthority::ScanPinned, 300)?;
        let member = controlled_member(&coordinator, pid)?;
        let spec = QuietGateSpec {
            tag: "t",
            base: Vec::new(),
            members: vec![member],
            declared: vec![DeclaredLoss {
                member,
                loss: AttributionLoss::ExecChanged,
                incarnations: vec![first],
            }],
            stopped: Vec::new(),
            shed: Vec::new(),
        };
        coordinator.record_join_refusal_for_test(first, AttributionLoss::ExecChanged);
        coordinator.record_join_refusal_for_test(second, AttributionLoss::GenerationChanged);
        coordinator.registry_mut().publish();
        let error = joint_quiet_gate::assert(&mut coordinator, &spec)
            .expect_err("an undeclared member refusal fails the q3 check");
        assert_eq!(
            error.downcast_ref::<QuietGateRefusal>(),
            Some(&QuietGateRefusal::MemberJoinRefusal {
                pid,
                loss: AttributionLoss::GenerationChanged,
            }),
            "the q3 check fails with the typed member refusal"
        );
        let mut coordinator = system_joint_coordinator(&[])?;
        coordinator.registry_mut().record_gap(RegistryGap {
            caller: None,
            module: None,
            pid: None,
            subject: "caller generation join refused".into(),
            reason: "members whose collected generation is not the admitted caller incarnation \
                 were not projected (their edges read uncertain): 1 generation_changed"
                .into(),
            budget: None,
            units: None,
        });
        let caller = coordinator
            .adapter_mut()
            .admit(pid, ImageAuthority::ScanPinned, 100)?;
        let member = controlled_member(&coordinator, pid)?;
        let spec = QuietGateSpec {
            tag: "t",
            base: Vec::new(),
            members: vec![member],
            declared: vec![DeclaredLoss {
                member,
                loss: AttributionLoss::ExecChanged,
                incarnations: vec![caller],
            }],
            stopped: Vec::new(),
            shed: Vec::new(),
        };
        coordinator.record_join_refusal_for_test(caller, AttributionLoss::GenerationChanged);
        coordinator.registry_mut().publish();
        let error = joint_quiet_gate::assert(&mut coordinator, &spec)
            .expect_err("a member refusing with an undeclared loss fails the q3 check");
        assert_eq!(
            error.downcast_ref::<QuietGateRefusal>(),
            Some(&QuietGateRefusal::MemberJoinRefusal {
                pid,
                loss: AttributionLoss::GenerationChanged,
            }),
            "the q3 check fails with the typed member refusal"
        );
        Ok(())
    }

    /// J1 (Devin dv2 F2 port): a refusal filed against a retired
    /// incarnation of a controlled member still fails the gate. The
    /// old per-incarnation `CallerId` match read it as ambient churn;
    /// the generation key (I10-I11) touches the member's live
    /// successor instead. Setup mirrors the review repro: admit,
    /// `retire_for_exec_handoff`, admit the retained successor, then
    /// plant against the retired first incarnation.
    #[test]
    fn join_gate_fails_for_retired_member_incarnation() -> anyhow::Result<()> {
        use crate::discovery::caller_registry::{ImageAuthority, RegistryGap};
        use crate::discovery::sweep_attribution::AttributionLoss;
        let mut coordinator = system_joint_coordinator(&[])?;
        coordinator.registry_mut().record_gap(RegistryGap {
            caller: None,
            module: None,
            pid: None,
            subject: "caller generation join refused".into(),
            reason: "members whose collected generation is not the admitted caller incarnation \
                 were not projected (their edges read uncertain): 1 exec_changed"
                .into(),
            budget: None,
            units: None,
        });
        let pid = std::process::id();
        let first = coordinator
            .adapter_mut()
            .admit(pid, ImageAuthority::ScanPinned, 100)?;
        let (_, pin) = coordinator
            .adapter_mut()
            .retire_for_exec_handoff(first, 200)
            .expect("the live caller retires with its pin");
        let mut detected = || Some(300u64);
        let second = coordinator
            .adapter_mut()
            .admit_retained_successor(pid, pin, ImageAuthority::ScanPinned, 250, &mut detected)
            .map_err(|failure| anyhow::anyhow!("{}", failure.reason))?;
        assert_eq!(
            coordinator.adapter().live_id(pid),
            Some(second),
            "the member binds the live successor, not the retired first incarnation"
        );
        let member = controlled_member(&coordinator, pid)?;
        coordinator.record_join_refusal_for_test(first, AttributionLoss::ExecChanged);
        coordinator.registry_mut().publish();
        let spec = QuietGateSpec {
            tag: "t",
            base: Vec::new(),
            members: vec![member],
            declared: Vec::new(),
            stopped: Vec::new(),
            shed: Vec::new(),
        };
        let error = joint_quiet_gate::assert(&mut coordinator, &spec)
            .expect_err("a refusal against the retired incarnation fails the gate");
        assert_eq!(
            error.downcast_ref::<QuietGateRefusal>(),
            Some(&QuietGateRefusal::MemberJoinRefusal {
                pid,
                loss: AttributionLoss::ExecChanged,
            }),
            "the gate fails with the typed member refusal"
        );
        Ok(())
    }

    /// J2 (I11 ambient by pid): a refusal for another pid passes, even
    /// when both its start times equal the member's: the pid alone
    /// proves ambient.
    #[test]
    fn join_check_passes_for_another_pid() {
        use crate::discovery::caller_registry::CallerId;
        use crate::discovery::engine::inventory_coordinator::JoinRefusalPose;
        use crate::discovery::sweep_attribution::AttributionLoss;
        let member = ControlledMember {
            pid: 1001,
            start_time: Some(7001),
        };
        let poses = [JoinRefusalPose {
            caller: CallerId(5),
            pid: 1002,
            admitted_start_time: Some(7001),
            collected_start_time: Some(7001),
            incarnation: None,
            loss: AttributionLoss::ExecChanged,
        }];
        assert_eq!(
            check_join_refusals_against_members(&poses, &[member], &[]),
            Ok(()),
            "a refusal for another pid is ambient churn"
        );
    }

    /// J3 (I11 ambient by generation): same pid, both start times
    /// known and both different from the member's: passes (pid reuse
    /// with a new generation is not the member).
    #[test]
    fn join_check_passes_when_both_start_times_differ() {
        use crate::discovery::caller_registry::CallerId;
        use crate::discovery::engine::inventory_coordinator::JoinRefusalPose;
        use crate::discovery::sweep_attribution::AttributionLoss;
        let member = ControlledMember {
            pid: 1001,
            start_time: Some(7001),
        };
        let poses = [JoinRefusalPose {
            caller: CallerId(5),
            pid: 1001,
            admitted_start_time: Some(7002),
            collected_start_time: Some(7003),
            incarnation: None,
            loss: AttributionLoss::ExecChanged,
        }];
        assert_eq!(
            check_join_refusals_against_members(&poses, &[member], &[]),
            Ok(()),
            "both sides known-different proves ambient"
        );
    }

    /// N3 twin (J3 variant): same pid with one side equal to the
    /// member's start time and the other known-different fails: one
    /// known-different side is not enough, both must differ.
    #[test]
    fn join_check_fails_when_one_start_time_matches() {
        use crate::discovery::caller_registry::CallerId;
        use crate::discovery::engine::inventory_coordinator::JoinRefusalPose;
        use crate::discovery::sweep_attribution::AttributionLoss;
        let member = ControlledMember {
            pid: 1001,
            start_time: Some(7001),
        };
        let poses = [JoinRefusalPose {
            caller: CallerId(5),
            pid: 1001,
            admitted_start_time: Some(7001),
            collected_start_time: Some(7002),
            incarnation: None,
            loss: AttributionLoss::ExecChanged,
        }];
        assert_eq!(
            check_join_refusals_against_members(&poses, &[member], &[]),
            Err(QuietGateRefusal::MemberJoinRefusal {
                pid: 1001,
                loss: AttributionLoss::ExecChanged,
            }),
            "one equal side is never ambient"
        );
    }

    /// J4a (I11 unknown is not ambient): same pid with an unknown
    /// admitted start time fails, even though the collected side is
    /// known-different.
    #[test]
    fn join_check_fails_when_admitted_start_time_is_unknown() {
        use crate::discovery::caller_registry::CallerId;
        use crate::discovery::engine::inventory_coordinator::JoinRefusalPose;
        use crate::discovery::sweep_attribution::AttributionLoss;
        let member = ControlledMember {
            pid: 1001,
            start_time: Some(7001),
        };
        let poses = [JoinRefusalPose {
            caller: CallerId(5),
            pid: 1001,
            admitted_start_time: None,
            collected_start_time: Some(7002),
            incarnation: None,
            loss: AttributionLoss::ExecChanged,
        }];
        assert_eq!(
            check_join_refusals_against_members(&poses, &[member], &[]),
            Err(QuietGateRefusal::MemberJoinRefusal {
                pid: 1001,
                loss: AttributionLoss::ExecChanged,
            }),
            "an unknown admitted side is never ambient"
        );
    }

    /// J4b (I11 unknown is not ambient): same pid with an unknown
    /// collected start time fails, even though the admitted side is
    /// known-different.
    #[test]
    fn join_check_fails_when_collected_start_time_is_unknown() {
        use crate::discovery::caller_registry::CallerId;
        use crate::discovery::engine::inventory_coordinator::JoinRefusalPose;
        use crate::discovery::sweep_attribution::AttributionLoss;
        let member = ControlledMember {
            pid: 1001,
            start_time: Some(7001),
        };
        let poses = [JoinRefusalPose {
            caller: CallerId(5),
            pid: 1001,
            admitted_start_time: Some(7002),
            collected_start_time: None,
            incarnation: None,
            loss: AttributionLoss::ExecChanged,
        }];
        assert_eq!(
            check_join_refusals_against_members(&poses, &[member], &[]),
            Err(QuietGateRefusal::MemberJoinRefusal {
                pid: 1001,
                loss: AttributionLoss::ExecChanged,
            }),
            "an unknown collected side is never ambient"
        );
    }

    /// J5 (I12 declared exact): the declared `(member, loss,
    /// incarnations)` excuses exactly its triple. E + `ExecChanged` on
    /// `e_pre` passes and on `e_post` passes; on a third incarnation
    /// fails; E + `GenerationChanged` fails; another member +
    /// `ExecChanged` fails.
    #[test]
    fn join_check_declared_loss_matches_exactly() {
        use crate::discovery::caller_registry::CallerId;
        use crate::discovery::engine::inventory_coordinator::JoinRefusalPose;
        use crate::discovery::sweep_attribution::AttributionLoss;
        let e = ControlledMember {
            pid: 500,
            start_time: Some(5000),
        };
        let d = ControlledMember {
            pid: 501,
            start_time: Some(5001),
        };
        let members = [e, d];
        let (e_pre, e_post, e_third) = (CallerId(21), CallerId(22), CallerId(23));
        let declared = [DeclaredLoss {
            member: e,
            loss: AttributionLoss::ExecChanged,
            incarnations: vec![e_pre, e_post],
        }];
        let pose = |caller: CallerId,
                    pid: u32,
                    start: u64,
                    incarnation: Option<u32>,
                    loss: AttributionLoss| {
            JoinRefusalPose {
                caller,
                pid,
                admitted_start_time: Some(start),
                collected_start_time: Some(start),
                incarnation,
                loss,
            }
        };
        assert_eq!(
            check_join_refusals_against_members(
                &[pose(
                    e_pre,
                    500,
                    5000,
                    Some(0),
                    AttributionLoss::ExecChanged
                )],
                &members,
                &declared,
            ),
            Ok(()),
            "the declared pre-exec incarnation is excused"
        );
        assert_eq!(
            check_join_refusals_against_members(
                &[pose(
                    e_post,
                    500,
                    5000,
                    Some(1),
                    AttributionLoss::ExecChanged
                )],
                &members,
                &declared,
            ),
            Ok(()),
            "the declared post-exec incarnation is excused"
        );
        assert_eq!(
            check_join_refusals_against_members(
                &[pose(
                    e_third,
                    500,
                    5000,
                    Some(2),
                    AttributionLoss::ExecChanged
                )],
                &members,
                &declared,
            ),
            Err(QuietGateRefusal::MemberJoinRefusal {
                pid: 500,
                loss: AttributionLoss::ExecChanged,
            }),
            "a third incarnation is not declared"
        );
        assert_eq!(
            check_join_refusals_against_members(
                &[pose(
                    e_pre,
                    500,
                    5000,
                    Some(0),
                    AttributionLoss::GenerationChanged
                )],
                &members,
                &declared,
            ),
            Err(QuietGateRefusal::MemberJoinRefusal {
                pid: 500,
                loss: AttributionLoss::GenerationChanged,
            }),
            "an undeclared loss kind is not excused"
        );
        assert_eq!(
            check_join_refusals_against_members(
                &[pose(
                    e_pre,
                    501,
                    5001,
                    Some(0),
                    AttributionLoss::ExecChanged
                )],
                &members,
                &declared,
            ),
            Err(QuietGateRefusal::MemberJoinRefusal {
                pid: 501,
                loss: AttributionLoss::ExecChanged,
            }),
            "another member is not the declared one"
        );
    }

    /// J6 (I13 fail-closed; the old untyped twin, strengthened): a
    /// join-refused row with no typed per-caller evidence fails with
    /// `UntypedJoinRefusal` instead of excusing blindly. Live rows
    /// always carry recordings (same loop files both); a bare row
    /// means the evidence is missing, never ambient churn.
    #[test]
    fn join_refused_aggregate_without_typed_evidence_fails() -> anyhow::Result<()> {
        use crate::discovery::caller_registry::RegistryGap;
        let mut coordinator = system_joint_coordinator(&[])?;
        coordinator.registry_mut().record_gap(RegistryGap {
            caller: None,
            module: None,
            pid: None,
            subject: "caller generation join refused".into(),
            reason: "members whose collected generation is not the admitted caller incarnation \
                 were not projected (their edges read uncertain): 1 exec_changed"
                .into(),
            budget: None,
            units: None,
        });
        coordinator.registry_mut().publish();
        let spec = QuietGateSpec {
            tag: "t",
            base: Vec::new(),
            members: vec![ControlledMember {
                pid: 1001,
                start_time: Some(7001),
            }],
            declared: Vec::new(),
            stopped: Vec::new(),
            shed: Vec::new(),
        };
        let error = joint_quiet_gate::assert(&mut coordinator, &spec)
            .expect_err("a row without typed evidence fails fail-closed");
        assert_eq!(
            error.downcast_ref::<QuietGateRefusal>(),
            Some(&QuietGateRefusal::UntypedJoinRefusal),
            "the gate fails with the typed untyped refusal"
        );
        Ok(())
    }

    /// N9: the adverse tail accepts only its planted member refusal.
    /// The gate passes on a join row with ambient churn; then an
    /// unexempted loss gap lands, so the tail's gate run fails at the
    /// quiet stage for another reason while the tail's own plant is
    /// ambient too. The tail must fail (not mistake any error for its
    /// plant): a tail that accepts any `Err` returns `Ok` here.
    #[test]
    fn adverse_tail_rejects_non_member_gate_failure() -> anyhow::Result<()> {
        use crate::discovery::caller_registry::{CallerId, RegistryGap};
        use crate::discovery::sweep_attribution::AttributionLoss;
        let mut coordinator = system_joint_coordinator(&[])?;
        coordinator.registry_mut().record_gap(RegistryGap {
            caller: None,
            module: None,
            pid: None,
            subject: "caller generation join refused".into(),
            reason: "members whose collected generation is not the admitted caller incarnation \
                 were not projected (their edges read uncertain): 1 exec_changed"
                .into(),
            budget: None,
            units: None,
        });
        coordinator.record_join_refusal_for_test(CallerId(99), AttributionLoss::ExecChanged);
        coordinator.registry_mut().publish();
        // The plant names an unknown caller (pid 0), ambient against
        // the hand-held member, so the normal gate passes.
        let spec = QuietGateSpec {
            tag: "t",
            base: Vec::new(),
            members: vec![ControlledMember {
                pid: 1001,
                start_time: Some(7001),
            }],
            declared: Vec::new(),
            stopped: Vec::new(),
            shed: Vec::new(),
        };
        let passed = joint_quiet_gate::assert(&mut coordinator, &spec)?;
        // An unexempted loss gap lands after the pass: the tail's
        // gate run fails at the quiet stage, and the tail's own
        // plant (unknown caller) is ambient too.
        coordinator.registry_mut().record_gap(RegistryGap {
            caller: None,
            module: None,
            pid: None,
            subject: "n9 unexempted loss".into(),
            reason: "probe".into(),
            budget: None,
            units: None,
        });
        coordinator.registry_mut().publish();
        let tail = joint_quiet_gate::adverse_tail(
            &mut coordinator,
            &spec,
            passed,
            CallerId(99),
            AttributionLoss::ExecChanged,
        );
        assert!(
            tail.is_err(),
            "the tail rejects a gate failure that is not its planted member refusal"
        );
        Ok(())
    }
}
