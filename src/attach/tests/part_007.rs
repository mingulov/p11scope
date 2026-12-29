
#[test]
fn unsupported_environment_context_keeps_non_load_errors_verbatim() {
    // Only a genuine program-load refusal is summarized; any other
    // failure keeps its chain, with the hint added in front.
    let before = anyhow::anyhow!("some other failure").context("starting workers");
    let expected = format!("{before:#}");
    let after = unsupported_environment_context(before);
    let rendered = format!("{after:#}");
    assert!(rendered.starts_with(UNSUPPORTED_ENV_HINT), "{rendered}");
    assert!(rendered.ends_with(&expected), "{rendered}");
}

fn expected_preparation(unsafe_object: bool) -> Vec<SessionPreparation> {
    use SessionPreparation::*;
    let mut steps = vec![
        ValidatePolicy,
        ValidateRuntime,
        ValidateStopGate,
        ValidatePrograms,
        PublishScope,
        PrepareIdentity,
        PublishDescriptors,
        PublishAsync,
        PublishShapes,
        PublishAttributes,
        PublishObjects,
        FreezePublished,
        SelectScope,
        LoadProgram("dl_debug_state"),
        LoadProgram("function_list_entry"),
        LoadProgram("function_list_return"),
        LoadProgram("interface_entry"),
        LoadProgram("interface_list_entry"),
        LoadProgram("interface_list_return"),
        LoadProgram("interface_list_worker"),
        LoadProgram("interface_return"),
        LoadProgram("p11_entry"),
    ];
    if unsafe_object {
        steps.extend([
            LoadProgram("p11_entry_ia32"),
            LoadProgram("p11_entry_template"),
            LoadProgram("p11_entry_template_pair"),
            LoadProgram("p11_entry_template_second"),
            LoadProgram("p11_entry_template_types"),
        ]);
    }
    steps.extend([
        LoadProgram("p11_return"),
        LoadProgram("sched_process_exec"),
        LoadProgram("sched_process_exit"),
        LoadProgram("task_newtask"),
        LoadImagePrograms,
        FreezeDeferred("CONFIG"),
        FreezeDeferred("DESCRIPTORS"),
        FreezeDeferred("OBJECT_DESCRIPTORS"),
        PublishTailCalls,
        PrepareEventsDomain,
    ]);
    steps
}

#[test]
fn image_program_load_precedes_deferred_freeze_and_lifecycle_activation() {
    for unsafe_object in [false, true] {
        let image_loaded = std::cell::Cell::new(false);
        let deferred_frozen = std::cell::Cell::new(0);
        let activation_called = std::cell::Cell::new(false);
        let preparation =
            prepare_session_with(unsafe_object, StaticRoots::Detailed, false, false, |step| {
                if step == SessionPreparation::LoadImagePrograms {
                    assert_eq!(deferred_frozen.get(), 0);
                    image_loaded.set(true);
                }
                if let SessionPreparation::FreezeDeferred(_) = step {
                    anyhow::ensure!(
                        image_loaded.get(),
                        "native query/hooks must load before deferred policy freeze"
                    );
                    deferred_frozen.set(deferred_frozen.get() + 1);
                }
                Ok(())
            });
        activate_after_preparation_with(preparation, || {
            assert!(image_loaded.get());
            assert_eq!(deferred_frozen.get(), 3);
            activation_called.set(true);
            Ok(())
        })
        .unwrap();
        assert!(activation_called.get());
    }
}

#[test]
fn counter_program_load_precedes_deferred_freeze_and_activation() {
    for roots in [StaticRoots::Detailed, StaticRoots::CounterBanks] {
        for fail_counter in [false, true] {
            let mut seen = Vec::new();
            let mut activated = false;
            let preparation = prepare_session_with(false, roots, false, false, |step| {
                if step == SessionPreparation::LoadCounterPrograms {
                    anyhow::ensure!(
                        !seen.iter().any(|step| matches!(
                            step,
                            SessionPreparation::FreezeDeferred(_)
                                | SessionPreparation::PublishTailCalls
                        )),
                        "counter roots must load before readonly policy freezes"
                    );
                }
                seen.push(step);
                if fail_counter && step == SessionPreparation::LoadCounterPrograms {
                    anyhow::bail!("injected counter root load failure");
                }
                Ok(())
            });
            let result = activate_after_preparation_with(preparation, || {
                activated = true;
                Ok(())
            });
            if roots == StaticRoots::CounterBanks {
                let load = seen
                    .iter()
                    .position(|step| *step == SessionPreparation::LoadCounterPrograms)
                    .unwrap();
                assert_eq!(
                    seen.iter()
                        .filter(|step| { **step == SessionPreparation::LoadCounterPrograms })
                        .count(),
                    1
                );
                if fail_counter {
                    assert!(result.is_err());
                    assert!(!activated);
                    assert_eq!(seen.last(), Some(&SessionPreparation::LoadCounterPrograms));
                } else {
                    result.unwrap();
                    assert!(activated);
                    let freeze = seen
                        .iter()
                        .position(|step| matches!(step, SessionPreparation::FreezeDeferred(_)))
                        .unwrap();
                    assert!(load < freeze);
                }
            } else {
                result.unwrap();
                assert!(activated);
                assert_eq!(seen, expected_preparation(false));
            }
        }
    }
}

/// What the key-tracking session loads, and that each program it attaches
/// afterwards is among them: an unloaded one would fail the start.
#[test]
fn the_key_tracking_session_loads_exactly_what_it_attaches() {
    for key_sizes in [false, true] {
        let mut loaded = std::collections::BTreeSet::new();
        prepare_session_with(false, StaticRoots::Detailed, true, key_sizes, |step| {
            if let SessionPreparation::LoadProgram(name) = step {
                loaded.insert(name);
            }
            Ok(())
        })
        .unwrap();
        // The lifecycle hooks as the session attaches them, and the roots its
        // endpoints are armed with.
        let mut attached: Vec<&str> =
            super::session::attach_lifecycle_with(&mut (), |_, name| Ok(name), |_, _, _| Ok(()))
                .unwrap();
        attached.extend(super::journal::PROGRAMS);
        if key_sizes {
            attached.extend(super::journal::LENGTH_PROGRAMS);
        }
        for name in &attached {
            assert!(loaded.contains(name), "{name} is attached but not loaded");
        }
        let mut expected = std::collections::BTreeSet::from([
            "p11_entry_journal",
            "p11_return_journal",
            "sched_process_exec",
            "sched_process_exit",
            "task_newtask",
        ]);
        if key_sizes {
            expected.extend(["p11_entry_journal_length", "p11_return_journal_length"]);
        }
        assert_eq!(loaded, expected, "key sizes {key_sizes}");
    }
}

/// The loader, getter and interface-worker programs, spelled out.
const NEVER_ATTACHED_BY_THE_LANE: [&str; 8] = [
    "dl_debug_state",
    "function_list_entry",
    "function_list_return",
    "interface_list_entry",
    "interface_list_return",
    "interface_list_worker",
    "interface_entry",
    "interface_return",
];

fn expected_preparation_journal(key_sizes: bool) -> Vec<SessionPreparation> {
    use SessionPreparation::*;
    let mut steps = vec![
        ValidatePolicy,
        ValidateRuntime,
        ValidateStopGate,
        ValidatePrograms,
        PublishScope,
        PrepareIdentity,
        PublishDescriptors,
        PublishAsync,
        PublishShapes,
        PublishAttributes,
        PublishObjects,
        PublishJournalClasses,
        FreezePublished,
        SelectScope,
    ];
    // The key-tracking lane arms no loader or getter hook.
    steps.extend(
        super::journal::journal_load_programs(key_sizes)
            .into_iter()
            .filter(|name| !NEVER_ATTACHED_BY_THE_LANE.contains(name))
            .map(LoadProgram),
    );
    steps.extend([
        LoadImagePrograms,
        FreezeDeferred("CONFIG"),
        FreezeDeferred("DESCRIPTORS"),
        FreezeDeferred("OBJECT_DESCRIPTORS"),
        FreezeDeferred("JOURNAL_CLASSES"),
        PublishTailCalls,
        PrepareEventsDomain,
    ]);
    steps
}

/// Journal roots add class publication immediately before the published
/// freeze, load the swapped pair, and freeze the class array after the
/// loads. The ordinary order is unchanged, and a class-fill failure
/// stops preparation with no activation.
#[test]
fn journal_preparation_orders_classes_before_freeze_and_pair_at_load() {
    let mut ordinary = Vec::new();
    prepare_session_with(false, StaticRoots::Detailed, false, false, |step| {
        ordinary.push(step);
        Ok(())
    })
    .unwrap();
    assert_eq!(ordinary, expected_preparation(false));
    for key_sizes in [false, true] {
        let expected = expected_preparation_journal(key_sizes);
        for unsafe_object in [false, true] {
            let mut seen = Vec::new();
            prepare_session_with(
                unsafe_object,
                StaticRoots::Detailed,
                true,
                key_sizes,
                |step| {
                    seen.push(step);
                    Ok(())
                },
            )
            .unwrap();
            assert_eq!(seen, expected, "key_sizes={key_sizes}");
        }
        let loads: Vec<_> = expected
            .iter()
            .filter_map(|step| match step {
                SessionPreparation::LoadProgram(name) => Some(*name),
                _ => None,
            })
            .collect();
        assert_eq!(
            loads.contains(&"p11_entry_journal_length"),
            key_sizes,
            "key_sizes={key_sizes}: length entry loads iff flagged"
        );
        assert_eq!(
            loads.contains(&"p11_return_journal_length"),
            key_sizes,
            "key_sizes={key_sizes}: length return loads iff flagged"
        );
    }
    let expected = expected_preparation_journal(false);
    let classes = expected
        .iter()
        .position(|step| *step == SessionPreparation::PublishJournalClasses)
        .unwrap();
    let freeze = expected
        .iter()
        .position(|step| *step == SessionPreparation::FreezePublished)
        .unwrap();
    assert_eq!(classes + 1, freeze);
    assert_eq!(
        expected
            .iter()
            .filter(|step| **step == SessionPreparation::PublishJournalClasses)
            .count(),
        1
    );
    let loads: Vec<_> = expected
        .iter()
        .filter_map(|step| match step {
            SessionPreparation::LoadProgram(name) => Some(*name),
            _ => None,
        })
        .collect();
    assert!(loads.contains(&"p11_entry_journal"));
    assert!(loads.contains(&"p11_return_journal"));
    assert!(!loads.contains(&"p11_entry"));
    assert!(!loads.contains(&"p11_return"));
    assert_eq!(
        loads,
        super::journal::journal_expected_programs()
            .into_iter()
            .filter(|name| !NEVER_ATTACHED_BY_THE_LANE.contains(name))
            .collect::<Vec<_>>()
    );
    let last_load = expected
        .iter()
        .rposition(|step| matches!(step, SessionPreparation::LoadProgram(_)))
        .unwrap();
    let classes_freeze = expected
        .iter()
        .position(|step| *step == SessionPreparation::FreezeDeferred("JOURNAL_CLASSES"))
        .unwrap();
    assert!(last_load < classes_freeze);
    assert!(!expected.contains(&SessionPreparation::LoadCounterPrograms));
    for fail_classes in [false, true] {
        let mut seen = Vec::new();
        let mut activated = false;
        let preparation = prepare_session_with(false, StaticRoots::Detailed, true, false, |step| {
            seen.push(step);
            if fail_classes && step == SessionPreparation::PublishJournalClasses {
                anyhow::bail!("injected journal class fill failure");
            }
            Ok(())
        });
        let result = activate_after_preparation_with(preparation, || {
            activated = true;
            Ok(())
        });
        if fail_classes {
            assert!(result.is_err());
            assert!(!activated);
            assert_eq!(
                seen.last(),
                Some(&SessionPreparation::PublishJournalClasses)
            );
        } else {
            result.unwrap();
            assert!(activated);
            assert_eq!(seen, expected);
        }
    }
}

/// R-a: without a built production object the Session preparation
/// reports the finite unbuilt reason before any load or attach. The
/// journal-selected configuration instead resolves through the
/// flavor-acceptance twin; ordinary preparation is unchanged above.
#[test]
fn journal_unbuilt_reports_unlinked_through_session_preparation() {
    if env!("P11SCOPE_JOURNAL_ENABLED") == "1" {
        assert_eq!(env!("P11SCOPE_JOURNAL_OUTPUTS"), "journal-v1");
        return;
    }
    let scope = Scope::System;
    let error = Session::prepare_inner_unlinked(
        &scope,
        CapturePolicy::Allowlisted,
        None,
        None,
        None,
        &AttachWay::for_test(AttachBackend::Singles, &scope),
        None,
        None,
        Some(&journal::JournalSpec { key_sizes: false }),
        false,
        false,
        None,
        None,
    )
    .err()
    .expect("unbuilt journal preparation refuses");
    assert!(
        format!("{error:#}").contains("journal-pair-unavailable-in-build"),
        "{error:#}"
    );
}

/// R-b: corrupt journal object bytes refuse the Session before any
/// load, naming the journal flavor.
#[test]
fn journal_pair_load_error_refuses_session_before_any_load() {
    let scope = Scope::System;
    let prepared = journal::JournalPreparation {
        object: b"not an ELF object",
        key_sizes: false,
    };
    let error = Session::prepare_inner_unlinked_with_object(
        &scope,
        CapturePolicy::Allowlisted,
        None,
        None,
        None,
        &AttachWay::for_test(AttachBackend::Singles, &scope),
        None,
        None,
        Some(prepared),
        false,
        false,
        None,
        None,
    )
    .err()
    .expect("corrupt journal bytes refuse");
    let text = format!("{error:#}");
    assert!(
        text.contains("cannot determine journal BPF object flavor"),
        "{text}"
    );
}

/// R-c: journal bytes without the pair refuse with both roots named.
/// Ordinary bytes are the durable partial-attach fixture: they parse
/// but carry neither journal root.
#[test]
fn journal_pair_missing_from_inventory_refuses_with_named_roots() {
    let scope = Scope::System;
    let prepared = journal::JournalPreparation {
        object: crate::EBPF_OBJECT,
        key_sizes: false,
    };
    let error = Session::prepare_inner_unlinked_with_object(
        &scope,
        CapturePolicy::Allowlisted,
        None,
        None,
        None,
        &AttachWay::for_test(AttachBackend::Singles, &scope),
        None,
        None,
        Some(prepared),
        false,
        false,
        None,
        None,
    )
    .err()
    .expect("pair-less journal bytes refuse");
    let text = format!("{error:#}");
    assert!(text.contains("missing journal roots"), "{text}");
    assert!(text.contains("p11_entry_journal"), "{text}");
    assert!(text.contains("p11_return_journal"), "{text}");
}

/// Counter and journal preparations are mutually exclusive: the
/// combination refuses before either preparation acquires resources.
#[test]
fn journal_and_counter_preparations_refuse_together() {
    use crate::semantics_edge::resources::SemanticResourcePool;
    use p11scope_ebpf_common::CounterMode;
    let pool = SemanticResourcePool::reference_limit(64 * 1024 * 1024);
    let zero = counter_banks::BankReservation {
        retained_bytes: 0,
        transient_bytes: 0,
        metadata_bytes: 0,
        file_descriptors: 0,
    };
    let counter = counter_banks::CounterSpec::new(CounterMode::Counts, zero, pool.reserver());
    let scope = Scope::System;
    let error = Session::prepare_inner_unlinked(
        &scope,
        CapturePolicy::Allowlisted,
        None,
        None,
        None,
        &AttachWay::for_test(AttachBackend::Singles, &scope),
        None,
        Some(&counter),
        Some(&journal::JournalSpec { key_sizes: false }),
        false,
        false,
        None,
        None,
    )
    .err()
    .expect("counter/journal combination refuses");
    assert!(
        format!("{error:#}").contains("journal preparation refuses alongside counter preparation"),
        "{error:#}"
    );
}

/// The counter/journal combination refuses inside the Session start
/// before any flavor parse: even corrupt journal bytes report the
/// combination, never a parse error.
#[test]
fn journal_and_counter_policy_refuse_before_any_flavor_parse() {
    use p11scope_ebpf_common::CounterMode;
    let scope = Scope::System;
    let prepared = journal::JournalPreparation {
        object: b"not an ELF object",
        key_sizes: false,
    };
    let error = Session::prepare_inner_unlinked_with_object(
        &scope,
        CapturePolicy::Counter(CounterMode::Counts),
        None,
        None,
        None,
        &AttachWay::for_test(AttachBackend::Singles, &scope),
        None,
        None,
        Some(prepared),
        false,
        false,
        None,
        None,
    )
    .err()
    .expect("counter policy with journal bytes refuses");
    assert!(
        format!("{error:#}").contains("journal preparation refuses alongside counter preparation"),
        "{error:#}"
    );
}

#[test]
fn preparation_contract_runs_every_phase_successfully() {
    for unsafe_object in [false, true] {
        let mut seen = Vec::new();
        prepare_session_with(unsafe_object, StaticRoots::Detailed, false, false, |step| {
            seen.push(step);
            Ok(())
        })
        .unwrap();
        assert_eq!(seen, expected_preparation(unsafe_object));
    }
}

#[test]
fn successful_preparation_reaches_actual_lifecycle_activation() {
    for unsafe_object in [false, true] {
        let expected = expected_preparation(unsafe_object);
        let mut preparation = Vec::new();
        let mut activation_calls = 0;
        let mut attach_calls = Vec::new();
        let preparation_result =
            prepare_session_with(unsafe_object, StaticRoots::Detailed, false, false, |step| {
                preparation.push(step);
                Ok(())
            });
        let (events_domain, links) = activate_after_preparation_with(preparation_result, || {
            assert_eq!(preparation, expected);
            activation_calls += 1;
            let links = attach_lifecycle_with(
                &mut attach_calls,
                |calls, program| {
                    calls.push(program);
                    Ok(program)
                },
                |_, _, _| Ok(()),
            )?;
            Ok(("events-domain", links))
        })
        .unwrap();

        assert_eq!(events_domain, "events-domain");
        assert_eq!(activation_calls, 1);
        assert_eq!(
            attach_calls,
            ["sched_process_exec", "sched_process_exit", "task_newtask"]
        );
        assert_eq!(
            links,
            ["sched_process_exec", "sched_process_exit", "task_newtask"]
        );
    }
}

#[test]
fn preparation_contract_preserves_each_error_and_stops_later_operations() {
    #[derive(Debug)]
    struct Injected(usize);
    impl std::fmt::Display for Injected {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "injected phase {}", self.0)
        }
    }
    impl std::error::Error for Injected {}
    for unsafe_object in [false, true] {
        let expected = expected_preparation(unsafe_object);
        for fail in 0..expected.len() {
            let mut seen = Vec::new();
            let mut activation_calls = 0;
            let mut attach_calls = 0;
            let preparation_result =
                prepare_session_with(unsafe_object, StaticRoots::Detailed, false, false, |step| {
                    seen.push(step);
                    if seen.len() == fail + 1 {
                        return Err(Injected(fail).into());
                    }
                    Ok(())
                });
            let error = activate_after_preparation_with(preparation_result, || {
                activation_calls += 1;
                attach_lifecycle_with(
                    &mut attach_calls,
                    |calls, _| {
                        *calls += 1;
                        Ok(())
                    },
                    |_, _, _| Ok(()),
                )
            })
            .unwrap_err();
            assert_eq!(seen, expected[..=fail]);
            assert_eq!(activation_calls, 0);
            assert_eq!(attach_calls, 0);
            assert_eq!(error.downcast_ref::<Injected>().unwrap().0, fail);
            assert_eq!(error.to_string(), format!("injected phase {fail}"));
        }
    }
}

#[test]
fn successful_preparation_preserves_typed_activation_failure() {
    #[derive(Debug)]
    struct ActivationFailure;
    impl std::fmt::Display for ActivationFailure {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("typed activation failure")
        }
    }
    impl std::error::Error for ActivationFailure {}

    for unsafe_object in [false, true] {
        let mut activation_calls = 0;
        let preparation =
            prepare_session_with(unsafe_object, StaticRoots::Detailed, false, false, |_| {
                Ok(())
            });
        let result: Result<()> = activate_after_preparation_with(preparation, || {
            activation_calls += 1;
            Err(ActivationFailure.into())
        });
        let error = result.unwrap_err();
        assert_eq!(activation_calls, 1);
        assert!(error.downcast_ref::<ActivationFailure>().is_some());
        assert_eq!(error.to_string(), "typed activation failure");
    }
}

#[derive(Debug, PartialEq, Eq)]
enum TailOperation {
    Write(u32),
    Read(u32),
    Freeze,
}

#[test]
fn tail_contract_writes_reads_exact_ids_then_freezes() {
    let mut seen = Vec::new();
    publish_tail_calls_with(
        &mut seen,
        701,
        |seen, slot| {
            seen.push(TailOperation::Write(slot));
            Ok(())
        },
        |seen, slot| {
            seen.push(TailOperation::Read(slot));
            Ok(if slot == 0 { Some(701) } else { None })
        },
        |seen| {
            seen.push(TailOperation::Freeze);
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(
        seen,
        vec![
            TailOperation::Write(0),
            TailOperation::Read(0),
            TailOperation::Read(1),
            TailOperation::Freeze,
        ]
    );
}

#[test]
fn pair_contract_writes_reads_exact_id_then_freezes() {
    let mut seen = Vec::new();
    publish_pair_calls_with(
        &mut seen,
        902,
        |seen, slot| {
            seen.push(TailOperation::Write(slot));
            Ok(())
        },
        |seen, slot| {
            seen.push(TailOperation::Read(slot));
            assert_eq!(slot, 0);
            Ok(Some(902))
        },
        |seen| {
            seen.push(TailOperation::Freeze);
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(
        seen,
        vec![
            TailOperation::Write(0),
            TailOperation::Read(0),
            TailOperation::Freeze,
        ]
    );
}

#[test]
fn tail_contract_rejects_absence_wrong_ids_and_occupied_retired_slot_before_freeze() {
    for (worker_read, retired_read, message, reads) in [
        (None, None, "worker", vec![0]),
        (Some(700), None, "worker", vec![0]),
        (Some(701), Some(902), "retired", vec![0, 1]),
    ] {
        let mut seen = Vec::new();
        let error = publish_tail_calls_with(
            &mut seen,
            701,
            |_, _| Ok(()),
            |seen, slot| {
                seen.push(slot);
                Ok(if slot == 0 { worker_read } else { retired_read })
            },
            |_| panic!("inexact readback must not freeze"),
        )
        .unwrap_err();
        assert!(error.to_string().contains(message), "{error}");
        assert_eq!(seen, reads);
    }
}

#[test]
fn pair_contract_rejects_absence_and_wrong_id_before_freeze() {
    for (second_read, reads) in [(None, vec![0]), (Some(903), vec![0])] {
        let mut seen = Vec::new();
        let error = publish_pair_calls_with(
            &mut seen,
            902,
            |_, _| Ok(()),
            |seen, slot| {
                seen.push(slot);
                Ok(second_read)
            },
            |_| panic!("inexact readback must not freeze"),
        )
        .unwrap_err();
        assert!(error.to_string().contains("template-second"), "{error}");
        assert_eq!(seen, reads);
    }
}

#[test]
fn tail_contract_distinguishes_empty_retired_slot_from_lookup_failure() {
    for errno in [libc::ENOENT, libc::EPERM, libc::EIO] {
        let mut frozen = false;
        let result = publish_tail_calls_with(
            &mut frozen,
            701,
            |_, _| Ok(()),
            |_, slot| {
                program_array_lookup_result(
                    "TAIL_CALLS",
                    slot,
                    701,
                    if slot == 0 {
                        Ok(())
                    } else {
                        Err(io::Error::from_raw_os_error(errno))
                    },
                )
            },
            |frozen| {
                *frozen = true;
                Ok(())
            },
        );
        if errno == libc::ENOENT {
            result.unwrap();
            assert!(frozen);
        } else {
            let error = result.unwrap_err();
            assert_eq!(
                error.downcast_ref::<io::Error>().unwrap().raw_os_error(),
                Some(errno)
            );
            assert_eq!(error.to_string(), "reading back TAIL_CALLS[1]");
            assert!(!frozen);
        }
    }
}

#[test]
fn pair_contract_distinguishes_missing_slot_from_lookup_failure() {
    for errno in [libc::ENOENT, libc::EPERM, libc::EIO] {
        let mut frozen = false;
        let result = publish_pair_calls_with(
            &mut frozen,
            902,
            |_, _| Ok(()),
            |_, slot| {
                program_array_lookup_result(
                    "PAIR_CALLS",
                    slot,
                    902,
                    Err(io::Error::from_raw_os_error(errno)),
                )
            },
            |frozen| {
                *frozen = true;
                Ok(())
            },
        );
        let error = result.unwrap_err();
        assert!(!frozen);
        if errno == libc::ENOENT {
            assert!(error.to_string().contains("template-second"), "{error}");
        } else {
            assert_eq!(
                error.downcast_ref::<io::Error>().unwrap().raw_os_error(),
                Some(errno)
            );
            assert_eq!(error.to_string(), "reading back PAIR_CALLS[0]");
        }
    }
}

#[test]
fn tail_contract_preserves_every_io_failure_and_stops() {
    let expected = [
        TailOperation::Write(0),
        TailOperation::Read(0),
        TailOperation::Read(1),
        TailOperation::Freeze,
    ];
    for fail in 0..expected.len() {
        let mut seen = Vec::new();
        let record = |seen: &mut Vec<TailOperation>, op| -> Result<()> {
            seen.push(op);
            if seen.len() == fail + 1 {
                bail!("injected tail I/O failure {fail}");
            }
            Ok(())
        };
        let error = publish_tail_calls_with(
            &mut seen,
            701,
            |seen, slot| record(seen, TailOperation::Write(slot)),
            |seen, slot| {
                record(seen, TailOperation::Read(slot))?;
                Ok(if slot == 0 { Some(701) } else { None })
            },
            |seen| record(seen, TailOperation::Freeze),
        )
        .unwrap_err();
        assert_eq!(seen, expected[..=fail]);
        assert_eq!(
            error.to_string(),
            format!("injected tail I/O failure {fail}")
        );
    }
}

#[test]
fn pair_contract_preserves_every_io_failure_and_stops() {
    let expected = [
        TailOperation::Write(0),
        TailOperation::Read(0),
        TailOperation::Freeze,
    ];
    for fail in 0..expected.len() {
        let mut seen = Vec::new();
        let record = |seen: &mut Vec<TailOperation>, op| -> Result<()> {
            seen.push(op);
            if seen.len() == fail + 1 {
                bail!("injected pair I/O failure {fail}");
            }
            Ok(())
        };
        let error = publish_pair_calls_with(
            &mut seen,
            902,
            |seen, slot| record(seen, TailOperation::Write(slot)),
            |seen, slot| {
                record(seen, TailOperation::Read(slot))?;
                Ok(Some(902))
            },
            |seen| record(seen, TailOperation::Freeze),
        )
        .unwrap_err();
        assert_eq!(seen, expected[..=fail]);
        assert_eq!(
            error.to_string(),
            format!("injected pair I/O failure {fail}")
        );
    }
}
