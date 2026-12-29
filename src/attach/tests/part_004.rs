
#[test]
fn gate_identity_metadata_checks_every_tuple_field() {
    // Wrong metadata on any gate-1 map refuses, field by field.
    for (name, expected) in super::GATE_IDENTITY_MAPS {
        compare_map_metadata(name, expected, expected).unwrap();
        for actual in [
            ExactMapMetadata {
                map_type: MapType::Hash,
                ..expected
            },
            ExactMapMetadata {
                key_size: expected.key_size + 1,
                ..expected
            },
            ExactMapMetadata {
                value_size: expected.value_size + 1,
                ..expected
            },
            ExactMapMetadata {
                max_entries: expected.max_entries + 1,
                ..expected
            },
            ExactMapMetadata {
                flags: expected.flags ^ 1,
                ..expected
            },
        ] {
            assert!(
                compare_map_metadata(name, actual, expected).is_err(),
                "{name}: {actual:?}"
            );
        }
    }
}

#[test]
fn gate_identity_metadata_matches_embedded_gate_object() {
    // The build flavor and the embedded Detailed bytes agree: gate-1
    // carries all five maps with exact metadata, gate-0 carries none.
    let detailed = aya_obj::Object::parse(crate::EBPF_OBJECT).unwrap();
    if super::LOADER_GATE_BUILD {
        for (name, expected) in super::GATE_IDENTITY_MAPS {
            let actual = detailed
                .maps
                .get(name)
                .unwrap_or_else(|| panic!("{name} missing from the gate-1 object"));
            assert_eq!(actual.map_type(), expected.map_type as u32, "{name} type");
            assert_eq!(actual.key_size(), expected.key_size, "{name} key");
            assert_eq!(actual.value_size(), expected.value_size, "{name} value");
            assert_eq!(actual.max_entries(), expected.max_entries, "{name} entries");
            assert_eq!(actual.map_flags(), expected.flags, "{name} flags");
        }
    } else {
        for (name, _) in super::GATE_IDENTITY_MAPS {
            assert!(
                !detailed.maps.contains_key(name),
                "{name} must be absent from the gate-0 object"
            );
        }
    }
}

#[test]
fn gate_maps_are_absent_from_inventory_objects() {
    // The gate wires Detailed only; inventory objects never carry it.
    for bytes in [
        crate::EBPF_INVENTORY_OBJECT,
        crate::EBPF_INVENTORY_CALLERS_OBJECT,
    ] {
        let inventory = aya_obj::Object::parse(bytes).unwrap();
        for (name, _) in super::GATE_IDENTITY_MAPS {
            assert!(
                !inventory.maps.contains_key(name),
                "{name} must be absent from inventory objects"
            );
        }
    }
}

#[cfg(p11scope_counter_objects)]
#[test]
fn gate_maps_are_absent_from_counter_objects() {
    // Counter flavors compile without the gate define; their objects
    // stay gate-free in every flavor of this build.
    for bytes in [
        crate::EBPF_COUNTER_COUNTS_OBJECT,
        crate::EBPF_COUNTER_TIMESTAMPS_OBJECT,
        crate::EBPF_COUNTER_LATENCY_OBJECT,
    ] {
        let counter = aya_obj::Object::parse(bytes).unwrap();
        for (name, _) in super::GATE_IDENTITY_MAPS {
            assert!(
                !counter.maps.contains_key(name),
                "{name} must be absent from counter objects"
            );
        }
    }
}

#[test]
fn loader_gate_build_matches_embedded_object() {
    // The build-time gate selection and the embedded Detailed bytes
    // agree: the select map exists exactly in gate-1 builds.
    let detailed = aya_obj::Object::parse(crate::EBPF_OBJECT).unwrap();
    assert_eq!(
        super::LOADER_GATE_BUILD,
        detailed.maps.contains_key("IMAGE_BANK_SELECT"),
        "gate selection must match the embedded object"
    );
}

#[ignore = "privileged: gate session binds live gate and bank cells"]
#[test]
fn gate_session_binds_live_gate_and_bank_cells() -> anyhow::Result<()> {
    // The doctor self-preflight session, kept alive to read the cells:
    // gate-1 exposes the published select word and gate control
    // (limit 256, format 2, zero counters) while bank B stays
    // unpublished; gate-0 exposes none, and both snapshot
    // mappings report their honest refusal.
    let mut session = super::Session::start_inner(
        &super::Scope::Pid(std::process::id()),
        super::CapturePolicy::Allowlisted,
        None,
        None,
        None,
        &super::AttachWay::for_test(super::AttachBackend::Singles, &super::Scope::Pid(std::process::id())),
        None,
        None,
        None,
        false,
        false,
        super::host_stats_slots(),
        None,
    )?;
    if super::LOADER_GATE_BUILD {
        let select = session
            .image_bank_select()?
            .expect("gate-1 binds IMAGE_BANK_SELECT");
        assert_eq!(select.bank, 0);
        assert_eq!(select.prepared, [1, 0]);
        assert_eq!(select.cuts, 0);
        let gate = session
            .loader_gate_control()?
            .expect("gate-1 binds LOADER_GATE_CTL");
        assert_eq!(gate.limit, 256, "loader publishes the slot limit");
        assert_eq!(gate.format, 2, "loader publishes the row format");
        assert_eq!(gate.cutover, 0);
        assert_eq!(gate.admitted, 0);
        assert_eq!(gate.refusals, 0);
        assert_eq!(gate.retired, 0);
        assert_eq!(gate.reclaims, 0);
        assert_eq!(gate.retained, 0);
        assert_eq!(gate.retained_peak, 0);
        assert_eq!(gate.update_losses, 0);
        assert_eq!(gate.corrupt, 0);
        assert_eq!(gate.undecided, 0);
        let bank_b = session
            .bank_b_control()?
            .expect("gate-1 binds COOKIE_CTL_B");
        assert_eq!(
            bank_b.limit, 0,
            "bank B is unpublished before its preparation"
        );
        let driver = crate::discovery::loader_gate::LoaderAckDriver::open_unretired(
            &mut session.ebpf,
            4096,
        )?
        .expect("gate-1 binds the gate's maps");
        assert_eq!(driver.gate_row(0), Ok(crate::discovery::loader_gate::GateRow::Unused));
        assert_eq!(
            crate::metrics::loader_transitions(&session)?,
            Some(crate::metrics::LoaderTransitions::default()),
            "published gate control links zero totals"
        );
        assert!(
            crate::metrics::image_transitions(&session)?.is_none(),
            "unpublished bank B refuses honestly"
        );
    } else {
        assert!(session.image_bank_select()?.is_none());
        assert!(session.loader_gate_control()?.is_none());
        assert!(session.bank_b_control()?.is_none());
        assert!(session.open_loader_gate(4096)?.is_none());
        assert!(
            crate::metrics::loader_transitions(&session)?.is_none(),
            "gate-0 snapshots refuse honestly"
        );
        assert!(
            crate::metrics::image_transitions(&session)?.is_none(),
            "gate-0 snapshots refuse honestly"
        );
    }
    Ok(())
}

#[test]
fn embedded_object_identity_inventory_matches_build_selection() {
    // The doctor prepares identity from the real embedded Detailed
    // object: every task-storage map in it must be an accepted
    // identity map, or the load fails before any program runs. Aya
    // surfaces task-storage maps as Unsupported; mirror that
    // classification here without kernel syscalls.
    let detailed = aya_obj::Object::parse(crate::EBPF_OBJECT).unwrap();
    let unsupported = MapType::TaskStorage as u32;
    let inventory: Vec<(&str, bool)> = detailed
        .maps
        .iter()
        .map(|(name, map)| (name.as_str(), map.map_type() == unsupported))
        .collect();
    assert!(
        inventory.iter().any(|(name, _)| *name == "TASK_COOKIE"),
        "embedded object names no TASK_COOKIE"
    );
    // The preparation selects the bank-B steps from the object in
    // hand, mirroring prepare_identity; the embedded Detailed
    // bytes must agree with the build that embedded them.
    let banked = inventory.iter().any(|(name, _)| *name == "TASK_COOKIE_B");
    assert_eq!(
        banked, LOADER_GATE_BUILD,
        "embedded Detailed bank selection disagrees with the build"
    );
    validate_identity_inventory(inventory.into_iter(), banked)
        .expect("embedded identity inventory must validate");
}

#[test]
fn identity_preparation_stops_at_every_write_readback_and_freeze_failure() {
    let mut expected = Vec::new();
    prepare_identity_with(true, false, |step| {
        expected.push(step);
        Ok(())
    })
    .unwrap();
    assert_eq!(
        expected,
        &[
            IdentityPreparation::WriteCookie,
            IdentityPreparation::ReadCookie,
            IdentityPreparation::WriteOwner,
            IdentityPreparation::ReadOwner,
            IdentityPreparation::WriteRoot,
            IdentityPreparation::ReadRoot,
            IdentityPreparation::SeedRoot,
            IdentityPreparation::ReadSeed,
            IdentityPreparation::Freeze("TASK_COOKIE"),
            IdentityPreparation::Freeze("THREAD_OWNER"),
            IdentityPreparation::Freeze("ROOT_AFFILIATION"),
            IdentityPreparation::Freeze("COOKIE_CTL"),
            IdentityPreparation::Freeze("OWNER_CTL"),
            IdentityPreparation::Freeze("ROOT_CTL")
        ]
    );
    for fail in 0..expected.len() {
        let mut calls = Vec::new();
        let mut linked = false;
        let result = prepare_identity_with(true, false, |step| {
            calls.push(step);
            if calls.len() == fail + 1 {
                bail!("injected setup failure");
            }
            Ok(())
        })
        .map(|()| {
            linked = true;
        });
        assert!(result.is_err());
        assert!(!linked);
        assert_eq!(calls, expected[..=fail]);
    }

    let mut unowned = Vec::new();
    prepare_identity_with(false, false, |step| {
        unowned.push(step);
        Ok(())
    })
    .unwrap();
    assert!(!unowned.contains(&IdentityPreparation::SeedRoot));
    assert!(!unowned.contains(&IdentityPreparation::ReadSeed));
    assert!(
        unowned
            .iter()
            .position(|step| *step == IdentityPreparation::ReadRoot)
            .unwrap()
            < unowned
                .iter()
                .position(|step| *step == IdentityPreparation::Freeze("ROOT_CTL"))
                .unwrap()
    );
    for fail in 0..unowned.len() {
        let mut calls = Vec::new();
        let mut completed = false;
        let result = prepare_identity_with(false, false, |step| {
            calls.push(step);
            if calls.len() == fail + 1 {
                bail!("injected unowned setup failure");
            }
            Ok(())
        })
        .map(|()| {
            completed = true;
        });
        assert!(result.is_err());
        assert!(!completed);
        assert!(!calls.contains(&IdentityPreparation::SeedRoot));
        assert!(!calls.contains(&IdentityPreparation::ReadSeed));
        assert_eq!(calls, unowned[..=fail]);
    }
}

#[test]
fn initial_bank_select_publishes_bank_a_prepared() {
    // The bank-aware allocator refuses every identity until the select
    // word is published; the initial image is bank A prepared, zero
    // counts, zero incarnations. Every word is pinned: a wrong bank or
    // prepared bit would refuse or misroute all issuance.
    let select = super::initial_bank_select();
    assert_eq!(select.bank, 0);
    assert_eq!(select.prepared, [1, 0]);
    assert_eq!(select.cuts, 0);
    assert_eq!(select.refusals, 0);
    assert_eq!(select.incarnation, [0, 0]);
    assert_eq!(select.folded, [0, 0]);
    assert_eq!(select.folds, 0);
    assert_eq!(select.folded_issued, 0);
    assert_eq!(select.update_losses, 0);
}

#[test]
fn bank_select_readback_rejects_each_field_mismatch() {
    let expected = super::initial_bank_select();
    super::validate_bank_select_readback(expected, expected).unwrap();
    // Twelve u64 words; each one alone must fail the exact readback.
    for word in 0..12 {
        let mut actual = expected;
        let cell = match word {
            0 => &mut actual.bank,
            1 => &mut actual.prepared[0],
            2 => &mut actual.prepared[1],
            3 => &mut actual.cuts,
            4 => &mut actual.refusals,
            5 => &mut actual.incarnation[0],
            6 => &mut actual.incarnation[1],
            7 => &mut actual.folded[0],
            8 => &mut actual.folded[1],
            9 => &mut actual.folds,
            10 => &mut actual.folded_issued,
            _ => &mut actual.update_losses,
        };
        *cell = cell.wrapping_add(1);
        assert!(
            super::validate_bank_select_readback(expected, actual).is_err(),
            "word {word} must fail the readback"
        );
    }
}

#[test]
fn gate_preparation_publishes_bank_select_before_freeze() {
    // Gate-1 preparation writes the bank-A select image with an exact
    // readback, then freezes the bank task storage. The select word
    // itself stays unfrozen: bank-B preparation and the later
    // fold-claim cycle rewrite it from userspace.
    let mut expected = Vec::new();
    prepare_identity_with(true, true, |step| {
        expected.push(step);
        Ok(())
    })
    .unwrap();
    assert_eq!(
        expected,
        &[
            IdentityPreparation::WriteCookie,
            IdentityPreparation::ReadCookie,
            IdentityPreparation::WriteBankSelect,
            IdentityPreparation::ReadBankSelect,
            IdentityPreparation::WriteLoaderGate,
            IdentityPreparation::ReadLoaderGate,
            IdentityPreparation::WriteOwner,
            IdentityPreparation::ReadOwner,
            IdentityPreparation::WriteRoot,
            IdentityPreparation::ReadRoot,
            IdentityPreparation::SeedRoot,
            IdentityPreparation::ReadSeed,
            IdentityPreparation::Freeze("TASK_COOKIE"),
            IdentityPreparation::Freeze("TASK_COOKIE_B"),
            IdentityPreparation::Freeze("THREAD_OWNER"),
            IdentityPreparation::Freeze("ROOT_AFFILIATION"),
            IdentityPreparation::Freeze("COOKIE_CTL"),
            IdentityPreparation::Freeze("OWNER_CTL"),
            IdentityPreparation::Freeze("ROOT_CTL"),
            IdentityPreparation::Freeze("LOADER_GATE_CTL"),
        ]
    );
    for fail in 0..expected.len() {
        let mut calls = Vec::new();
        let mut linked = false;
        let result = prepare_identity_with(true, true, |step| {
            calls.push(step);
            if calls.len() == fail + 1 {
                bail!("injected gate setup failure");
            }
            Ok(())
        })
        .map(|()| {
            linked = true;
        });
        assert!(result.is_err());
        assert!(!linked);
        assert_eq!(calls, expected[..=fail]);
    }
}

#[test]
fn gate_preparation_publishes_loader_control_before_freeze() {
    // Gate-1 preparation publishes limit 256 / format 2 with an exact
    // readback, then freezes LOADER_GATE_CTL against userspace writes
    // while LOADER_GATE_ACK stays writable for the later U1-U3 store.
    // Publication runs before links: every step below precedes program
    // loads in the session order.
    let mut observed = Vec::new();
    prepare_identity_with(true, true, |step| {
        observed.push(step);
        Ok(())
    })
    .unwrap();
    let position = |step| observed.iter().position(|actual| *actual == step).unwrap();
    assert!(
        position(IdentityPreparation::WriteLoaderGate)
            < position(IdentityPreparation::ReadLoaderGate)
    );
    assert!(
        position(IdentityPreparation::ReadLoaderGate)
            < position(IdentityPreparation::Freeze("LOADER_GATE_CTL"))
    );
    assert!(
        !observed.contains(&IdentityPreparation::Freeze("LOADER_GATE_ACK")),
        "the acknowledgement map stays unfrozen"
    );
    for fail in 0..observed.len() {
        let mut calls = Vec::new();
        let mut linked = false;
        let result = prepare_identity_with(true, true, |step| {
            calls.push(step);
            if calls.len() == fail + 1 {
                bail!("injected loader-gate setup failure");
            }
            Ok(())
        })
        .map(|()| {
            linked = true;
        });
        assert!(result.is_err());
        assert!(!linked);
        assert_eq!(calls, observed[..=fail]);
    }
}

#[test]
fn initial_loader_gate_control_publishes_limit_format() {
    // The loader-published image BPF's gate_control() accepts: limit
    // 256, format 2, every counter zero. Every word is pinned: a wrong
    // limit or format fails the gate closed and cutover never latches.
    let control = super::initial_loader_gate_control();
    assert_eq!(control.limit, 256);
    assert_eq!(control.cutover, 0);
    assert_eq!(control.admitted, 0);
    assert_eq!(control.refusals, 0);
    assert_eq!(control.retired, 0);
    assert_eq!(control.reclaims, 0);
    assert_eq!(control.retained, 0);
    assert_eq!(control.retained_peak, 0);
    assert_eq!(control.update_losses, 0);
    assert_eq!(control.corrupt, 0);
    assert_eq!(control.undecided, 0);
    assert_eq!(control.format, 2);
}

#[test]
fn loader_gate_control_readback_rejects_each_field_mismatch() {
    let expected = super::initial_loader_gate_control();
    super::validate_loader_gate_control_readback(expected, expected).unwrap();
    // Twelve u64 words; each one alone must fail the exact readback.
    for word in 0..12 {
        let mut actual = expected;
        let cell = match word {
            0 => &mut actual.limit,
            1 => &mut actual.cutover,
            2 => &mut actual.admitted,
            3 => &mut actual.refusals,
            4 => &mut actual.retired,
            5 => &mut actual.reclaims,
            6 => &mut actual.retained,
            7 => &mut actual.retained_peak,
            8 => &mut actual.update_losses,
            9 => &mut actual.corrupt,
            10 => &mut actual.undecided,
            _ => &mut actual.format,
        };
        *cell = cell.wrapping_add(1);
        assert!(
            super::validate_loader_gate_control_readback(expected, actual).is_err(),
            "word {word} must fail the readback"
        );
    }
}

#[test]
fn gate0_preparation_has_no_bank_steps() {
    // Gate-0 preparation keeps exactly the historical step sequence.
    let mut owned = Vec::new();
    prepare_identity_with(true, false, |step| {
        owned.push(step);
        Ok(())
    })
    .unwrap();
    assert!(!owned.contains(&IdentityPreparation::WriteBankSelect));
    assert!(!owned.contains(&IdentityPreparation::ReadBankSelect));
    assert!(
        !owned.contains(&IdentityPreparation::Freeze("TASK_COOKIE_B")),
        "gate-0 freezes no bank storage"
    );
    let mut unowned = Vec::new();
    prepare_identity_with(false, false, |step| {
        unowned.push(step);
        Ok(())
    })
    .unwrap();
    assert!(!unowned.contains(&IdentityPreparation::WriteBankSelect));
    assert!(!unowned.contains(&IdentityPreparation::ReadBankSelect));
}

#[test]
fn gate0_preparation_has_no_loader_gate_steps() {
    // Gate-0 preparation publishes and freezes no gate control: the
    // object carries no gate maps, so publication would refuse.
    for owned in [false, true] {
        let mut observed = Vec::new();
        prepare_identity_with(owned, false, |step| {
            observed.push(step);
            Ok(())
        })
        .unwrap();
        assert!(!observed.contains(&IdentityPreparation::WriteLoaderGate));
        assert!(!observed.contains(&IdentityPreparation::ReadLoaderGate));
        assert!(
            !observed.contains(&IdentityPreparation::Freeze("LOADER_GATE_CTL")),
            "gate-0 freezes no gate control"
        );
    }
}

#[test]
fn identity_controls_read_back_every_named_field() {
    assert_eq!(
        cookie_control_fields(ImageIdentityControl {
            limit: 1,
            next_ticket: 2,
            unavailable: 3,
            create_failures: 4,
            retry_exhausted: 5
        }),
        [1, 2, 3, 4, 5]
    );
    assert_eq!(
        owner_control_fields(ThreadOwnerControl {
            limit: 1,
            outstanding: 2,
            poison: 3,
            admission_failures: 4,
            reclamation_failures: 5,
            abandoned_start: 6,
            abandoned_discovery: 7
        }),
        [1, 2, 3, 4, 5, 6, 7]
    );
    assert_eq!(
        root_control_fields(RootAffiliationControl {
            affiliation_reserved: 1,
            failure_flags: 2,
            admission_failures: 3,
            create_failures: 4,
            malformed_failures: 5,
            classifier_failures: 6,
            delete_failures: 7,
            refund_failures: 8,
        }),
        [1, 2, 3, 4, 5, 6, 7, 8]
    );
}

#[test]
fn root_control_validator_rejects_each_individual_field_mismatch() {
    let expected = initial_root_control(true);
    validate_root_control_readback(expected, expected).unwrap();
    for actual in [
        RootAffiliationControl {
            affiliation_reserved: 0,
            ..expected
        },
        RootAffiliationControl {
            failure_flags: 1,
            ..expected
        },
        RootAffiliationControl {
            admission_failures: 1,
            ..expected
        },
        RootAffiliationControl {
            create_failures: 1,
            ..expected
        },
        RootAffiliationControl {
            malformed_failures: 1,
            ..expected
        },
        RootAffiliationControl {
            classifier_failures: 1,
            ..expected
        },
        RootAffiliationControl {
            delete_failures: 1,
            ..expected
        },
        RootAffiliationControl {
            refund_failures: 1,
            ..expected
        },
    ] {
        assert!(validate_root_control_readback(expected, actual).is_err());
    }
}

#[test]
fn root_seed_uses_exact_original_pidfd_abi_and_same_fd_readback() {
    use std::os::fd::{AsFd as _, AsRawFd as _};

    const TEST: &str =
        "attach::tests::root_seed_uses_exact_original_pidfd_abi_and_same_fd_readback";
    if !crate::test_support::isolation::enter(TEST, "root-seed-fd0") {
        return;
    }

    let map = tempfile::tempfile().unwrap();
    let stdin = std::io::stdin();
    assert_eq!(stdin.as_fd().as_raw_fd(), 0);
    let map_fd = map.as_fd();
    let pidfd = stdin.as_fd();
    let expected_map_fd = map_fd.as_raw_fd() as u32;
    let mut calls = Vec::new();
    root_affiliation_element_with(
        map_fd,
        pidfd,
        RootElementOperation::Seed,
        |command, attr, size| {
            assert_eq!(size, std::mem::size_of::<BpfMapElementAttr>());
            assert_eq!(attr.map_fd, expected_map_fd);
            // SAFETY: the production seam keeps exact typed storage live for the call.
            calls.push((
                command,
                unsafe { *(attr.key as *const i32) },
                unsafe { *(attr.value as *const u64) },
                attr.flags,
            ));
            Ok(())
        },
    )
    .unwrap();
    root_affiliation_element_with(
        map_fd,
        pidfd,
        RootElementOperation::Read,
        |command, attr, size| {
            assert_eq!(size, std::mem::size_of::<BpfMapElementAttr>());
            assert_eq!(attr.map_fd, expected_map_fd);
            // SAFETY: simulate the kernel's exact positive u64 readback.
            unsafe { *(attr.value as *mut u64) = 1 };
            calls.push((
                command,
                unsafe { *(attr.key as *const i32) },
                unsafe { *(attr.value as *const u64) },
                attr.flags,
            ));
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(calls, [(2, 0, 1, BPF_NOEXIST), (1, 0, 1, 0)]);
}

#[test]
fn root_seed_refuses_duplicate_absence_errors_and_nonpositive_readback() {
    use std::os::fd::AsFd as _;
    let map = tempfile::tempfile().unwrap();
    let process = tempfile::tempfile().unwrap();
    let map_fd = map.as_fd();
    let pidfd = process.as_fd();
    for (operation, errno) in [
        (RootElementOperation::Seed, libc::EEXIST),
        (RootElementOperation::Read, libc::ENOENT),
        (RootElementOperation::Read, libc::EPERM),
    ] {
        let error = root_affiliation_element_with(map_fd, pidfd, operation, |_, _, _| {
            Err(std::io::Error::from_raw_os_error(errno))
        })
        .unwrap_err();
        assert_eq!(
            error
                .root_cause()
                .downcast_ref::<std::io::Error>()
                .and_then(std::io::Error::raw_os_error),
            Some(errno)
        );
    }
    root_affiliation_element_with(map_fd, pidfd, RootElementOperation::Read, |_, attr, _| {
        // SAFETY: the production read seam supplies a live writable u64.
        unsafe { *(attr.value as *mut u64) = ROOT_AFFILIATION_POSITIVE };
        Ok(())
    })
    .unwrap();
    for invalid in [0, 2, u64::MAX] {
        let error = root_affiliation_element_with(
            map_fd,
            pidfd,
            RootElementOperation::Read,
            |_, attr, _| {
                // SAFETY: the production read seam supplies a live writable u64.
                unsafe { *(attr.value as *mut u64) = invalid };
                Ok(())
            },
        )
        .unwrap_err();
        assert!(format!("{error:#}").contains("expected positive value 1"));
    }
}

#[test]
fn root_seed_authority_requires_exact_pid_scope_and_original_descriptor() {
    use std::os::fd::{AsFd as _, AsRawFd as _};
    let missing = root_seed_authority(
        &Scope::Pid(17),
        17,
        Err(std::io::Error::other("process pin has no original pidfd")),
    )
    .unwrap_err();
    assert!(format!("{missing:#}").contains("no original pidfd"));
    let process = tempfile::tempfile().unwrap();
    let pidfd = process.as_fd();
    assert_eq!(
        root_seed_authority(&Scope::Pid(17), 17, Ok(pidfd))
            .unwrap()
            .as_raw_fd(),
        process.as_raw_fd()
    );
    assert!(root_seed_authority(&Scope::Pid(18), 17, Ok(pidfd)).is_err());
    let directory = tempfile::tempdir().unwrap();
    let dir = std::sync::Arc::new(std::fs::File::open(directory.path()).unwrap());
    assert!(
        root_seed_authority(
            &Scope::Cgroup {
                id: 1,
                path: directory.path().to_path_buf(),
                dir
            },
            17,
            Ok(pidfd)
        )
        .is_err()
    );
}

#[test]
fn root_seed_authority_accepts_a_cgroup_naming_the_child() {
    use std::os::fd::{AsFd as _, AsRawFd as _};
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("cgroup.procs"), "4242\n").unwrap();
    let scope = crate::scope::cgroup(dir.path()).unwrap();
    let process = tempfile::tempfile().unwrap();
    let pidfd = process.as_fd();
    assert_eq!(
        super::root_seed_authority(&scope, 4242, Ok(pidfd))
            .expect("a cgroup naming the child seeds")
            .as_raw_fd(),
        process.as_raw_fd()
    );
}

#[test]
fn root_seed_authority_refuses_a_cgroup_missing_the_child() {
    use std::os::fd::AsFd as _;
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("cgroup.procs"), "99999999\n").unwrap();
    let scope = crate::scope::cgroup(dir.path()).unwrap();
    let process = tempfile::tempfile().unwrap();
    let error = super::root_seed_authority(&scope, 4242, Ok(process.as_fd()))
        .expect_err("a cgroup missing the child seeds nothing");
    assert!(format!("{error:#}").contains("not a member"), "{error:#}");
}

#[test]
fn pid_lifecycle_tap_keeps_unowned_process_wide_arms_empty() {
    use super::{UProbeScope, pid_lifecycle_tap_for};
    use std::num::NonZeroU32;
    let domain = crate::events::DiscoveryDomain::test_standin(801);
    assert!(
        pid_lifecycle_tap_for(UProbeScope::AllProcesses, None, &domain).is_none(),
        "unowned all-processes carries no tap"
    );
    assert!(
        pid_lifecycle_tap_for(UProbeScope::CallingProcess, NonZeroU32::new(7), &domain).is_none(),
        "the calling-process arm stays empty even with an owned pid"
    );
}

#[test]
fn pid_lifecycle_tap_keeps_the_one_process_arm() {
    use super::{UProbeScope, pid_lifecycle_tap_for};
    use std::num::NonZeroU32;
    let domain = crate::events::DiscoveryDomain::test_standin(802);
    let tap = pid_lifecycle_tap_for(
        UProbeScope::OneProcess(NonZeroU32::new(7).unwrap()),
        None,
        &domain,
    )
    .expect("one-process keeps its tap");
    assert_eq!(tap.test_pid(), 7);
}

#[test]
fn pid_lifecycle_tap_covers_the_owned_child_beside_all_processes() {
    use super::{UProbeScope, pid_lifecycle_tap_for};
    use std::num::NonZeroU32;
    let domain = crate::events::DiscoveryDomain::test_standin(803);
    let tap = pid_lifecycle_tap_for(UProbeScope::AllProcesses, NonZeroU32::new(9), &domain)
        .expect("all-processes with an owned child taps the child");
    assert_eq!(tap.test_pid(), 9);
}

#[test]
fn root_control_is_zero_unowned_and_charged_once_owned() {
    assert_eq!(root_control_fields(initial_root_control(false)), [0; 8]);
    assert_eq!(
        root_control_fields(initial_root_control(true)),
        [1, 0, 0, 0, 0, 0, 0, 0]
    );
}

#[test]
fn required_hooks_rollback_all_prior_links_and_retain_source() {
    let hooks = ["sched_process_exec", "sched_process_exit", "task_newtask"];
    for fail in 0..3 {
        let mut operations = Vec::new();
        let error = attach_lifecycle_with(
            &mut operations,
            |operations, name| {
                operations.push(format!("attach {name}"));
                if name == hooks[fail] {
                    return Err(std::io::Error::from_raw_os_error(libc::EPERM).into());
                }
                Ok(name)
            },
            |operations, name, _| {
                operations.push(format!("detach {name}"));
                bail!("rollback {name} failed")
            },
        )
        .unwrap_err();
        assert!(error.downcast_ref::<std::io::Error>().is_some());
        let mut expected: Vec<_> = hooks[..=fail]
            .iter()
            .map(|name| format!("attach {name}"))
            .collect();
        expected.extend(
            hooks[..fail]
                .iter()
                .rev()
                .map(|name| format!("detach {name}")),
        );
        assert_eq!(operations, expected);
        let rendered = format!("{error:#}");
        assert!(rendered.contains(hooks[fail]));
        for name in &hooks[..fail] {
            assert!(rendered.contains(&format!("rollback {name} failed")));
        }
    }
    let mut calls = Vec::new();
    let links = attach_lifecycle_with(
        &mut calls,
        |calls, name| {
            calls.push(name);
            Ok(name)
        },
        |_, _, _| Ok(()),
    )
    .unwrap();
    assert_eq!(links, hooks);
    assert_eq!(calls, hooks);
}

#[test]
fn cleanup_hooks_detach_after_shuffled_static_dynamic_and_diagnostic_links() {
    let mut detached = Vec::new();
    let failures = detach_selected_with(
        vec![
            (ProducerProgram::RawTracePoint("sched_process_exit"), "exit"),
            (
                ProducerProgram::UProbe("function_list_return"),
                "dynamic return",
            ),
            (ProducerProgram::UProbe("p11_entry"), "diagnostic"),
            (ProducerProgram::RawTracePoint("sched_process_exec"), "exec"),
            (ProducerProgram::UProbe("p11_return"), "static return"),
            (ProducerProgram::BtfTracePoint("task_newtask"), "typed"),
            (
                ProducerProgram::UProbe("function_list_entry"),
                "dynamic entry",
            ),
            (ProducerProgram::UProbe("p11_entry"), "static entry"),
        ],
        |link| {
            detached.push(link);
            bail!("detach {link}")
        },
    );
    assert_eq!(failures.len(), 8);
    assert_eq!(&detached[6..], &["exit", "exec"]);
}

fn terminal_fixture_payload(
    file: &std::fs::File,
    producer: ProducerProgram,
) -> (OwnedLink, ProducerProgram) {
    (
        OwnedLink::Multi(vec![file.try_clone().unwrap().into()]),
        producer,
    )
}

#[test]
fn owner_terminal_hooks_registered_control_joins_actual_original_ownership() {
    let file = Arc::new(tempfile::tempfile().unwrap());
    let original = Arc::downgrade(&file);
    let worker = CleanupWorker::pre_start_with(
        Box::new(move |payload, _| {
            assert!(original.upgrade().unwrap().metadata().is_ok());
            drop(payload.take());
            Ok(())
        }),
        Arc::new(|| std::time::Duration::ZERO),
    );
    let mut source = Some(terminal_fixture_payload(
        &file,
        ProducerProgram::UProbe("p11_entry"),
    ));
    let mut calls = Vec::new();
    let mut failures = submit_terminal_ownership(&worker, Arc::new(vec![file]), |family| {
        calls.push(family);
        match family {
            TerminalProducerFamily::Registered => source.take().into_iter().map(Ok).collect(),
            TerminalProducerFamily::InstanceHooks => Vec::new(),
        }
    });
    let mut job = OwnedProducerDetach::Pending {
        worker,
        started: std::time::Instant::now(),
        had_work: true,
        progress: cleanup_worker::DetachPollPrinter::new(),
    };
    let mut detached = false;
    let mut out = Vec::new();
    job.drive(&mut failures, &mut detached, &mut 0, || false, &mut out)
        .unwrap();
    assert!(source.is_none() && detached);
    assert_eq!(
        calls
            .iter()
            .filter(|family| **family == TerminalProducerFamily::Registered)
            .count(),
        1
    );
    assert!(
        String::from_utf8(out)
            .unwrap()
            .contains("1/1 links released")
    );
}
