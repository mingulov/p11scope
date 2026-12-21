
#[test]
fn aya_cookie_contract_preserves_both_words_through_return_first_scheduling() {
    let mut first = test_slot(0x1020_3040);
    first.descriptor_index = 0x5060_7080;
    first.file_offset = 0x1234_5678_9abc;
    let mut second = test_slot(0xa1b2_c3d4);
    second.descriptor_index = 0xe5f6_0718;
    second.file_offset = 0x9876_5432_1000;
    for fail_return in [false, true] {
        let mut seen = Vec::new();
        let outcome = attach_targets_with(
            &[first.clone(), second.clone()],
            CapturePolicy::Allowlisted,
            false,
            |_| Ok(ElfAbi::Lp64),
            |program, slot, point| {
                let UProbeAttachLocation::AbsoluteOffset(offset) = point.location else {
                    panic!("slot attaches must retain the concrete file offset");
                };
                seen.push((program, slot.index, offset, point.cookie));
                if fail_return && program == "p11_return" && slot.index == 0x1020_3040 {
                    bail!("return refused");
                }
                Ok(())
            },
            |_| Some(10),
        )
        .unwrap();
        let mut expected = vec![
            (
                "p11_return",
                0x1020_3040,
                0x1234_5678_9abc,
                Some(0x5060_7080_1020_3040),
            ),
            (
                "p11_return",
                0xa1b2_c3d4,
                0x9876_5432_1000,
                Some(0xe5f6_0718_a1b2_c3d4),
            ),
        ];
        if !fail_return {
            expected.push((
                "p11_entry",
                0x1020_3040,
                0x1234_5678_9abc,
                Some(0x5060_7080_1020_3040),
            ));
        }
        expected.push((
            "p11_entry",
            0xa1b2_c3d4,
            0x9876_5432_1000,
            Some(0xe5f6_0718_a1b2_c3d4),
        ));
        assert_eq!(seen, expected);
        assert_eq!(outcome.failures.len(), usize::from(fail_return));
    }
}

#[derive(Default)]
struct DescriptorPublicationIo {
    writes: Vec<(u32, SlotSemantics)>,
    read_calls: usize,
}

#[test]
fn descriptor_publication_writes_the_full_fixed_inventory_then_reads_it_once() {
    let mut io = DescriptorPublicationIo::default();

    publish_descriptors(
        &mut io,
        |io, index, value| {
            io.writes.push((index, value));
            Ok(())
        },
        |io| {
            io.read_calls += 1;
            Ok(io.writes.iter().map(|(_, value)| *value).collect())
        },
    )
    .unwrap();

    assert_eq!(io.writes.len(), 105);
    assert_eq!(io.read_calls, 1);
    assert_eq!(
        io.writes,
        crate::kinds::DESCRIPTORS
            .iter()
            .copied()
            .enumerate()
            .map(|(index, value)| (index as u32, value))
            .collect::<Vec<_>>()
    );
}

#[test]
fn descriptor_publication_stops_at_each_injected_write_failure() {
    for failed_index in [0, 52, 104] {
        let mut io = DescriptorPublicationIo::default();

        let error = publish_descriptors(
            &mut io,
            |io, index, value| {
                io.writes.push((index, value));
                if index == failed_index {
                    anyhow::bail!("injected descriptor write failure at {index}");
                }
                Ok(())
            },
            |io| {
                io.read_calls += 1;
                Ok(Vec::new())
            },
        )
        .unwrap_err();

        assert_eq!(
            error.to_string(),
            format!("injected descriptor write failure at {failed_index}")
        );
        assert_eq!(
            io.writes
                .iter()
                .map(|(index, _)| *index)
                .collect::<Vec<_>>(),
            (0..=failed_index).collect::<Vec<_>>()
        );
        assert_eq!(io.read_calls, 0);
    }
}

#[test]
fn descriptor_publication_preserves_read_failure() {
    let mut io = DescriptorPublicationIo::default();

    let error = publish_descriptors(
        &mut io,
        |io, index, value| {
            io.writes.push((index, value));
            Ok(())
        },
        |io| {
            io.read_calls += 1;
            anyhow::bail!("injected descriptor read failure")
        },
    )
    .unwrap_err();

    assert_eq!(error.to_string(), "injected descriptor read failure");
    assert_eq!(io.writes.len(), 105);
    assert_eq!(io.read_calls, 1);
}

#[test]
fn descriptor_publication_rejects_every_inexact_readback_shape() {
    let expected = crate::kinds::DESCRIPTORS.to_vec();
    let mut missing = expected.clone();
    missing.pop();
    let mut extra = expected.clone();
    extra.push(SlotSemantics::COUNT_ONLY);
    let mut different = expected.clone();
    different[52].operations ^= 1;

    for actual in [missing, extra, different] {
        let mut io = DescriptorPublicationIo::default();
        let error = publish_descriptors(
            &mut io,
            |io, index, value| {
                io.writes.push((index, value));
                Ok(())
            },
            |io| {
                io.read_calls += 1;
                Ok(actual)
            },
        )
        .unwrap_err();

        assert_eq!(
            error.to_string(),
            "DESCRIPTORS exact readback differs from the fixed inventory"
        );
        assert_eq!(io.writes.len(), 105);
        assert_eq!(io.read_calls, 1);
    }
}

#[test]
fn rdonly_arrays_with_many_entries_freeze_only_after_programs_load() {
    // A frozen BPF_F_RDONLY_PROG array makes the verifier constant-fold
    // constant-offset reads of it, and the kernel's
    // `array_map_direct_value_addr()` refuses any array with
    // `max_entries != 1` with its internal ENOTSUPP. That reaches userspace
    // as a bare `os error 524` from BPF_PROG_LOAD with no rejection
    // message, and it is invisible on kernels new enough to have dropped
    // the restriction, so no dev-machine gate catches it. W3's `02eedbd`
    // took CONFIG from 1 to 2 entries and broke every kernel below ~7.0.
    for (name, meta) in BASE_POLICY_MAPS {
        let trips_the_kernel = matches!(meta.map_type, MapType::Array)
            && meta.flags & BPF_F_RDONLY_PROG != 0
            && meta.max_entries != 1;
        assert!(
            !trips_the_kernel || defers_freeze_until_loaded(name, &meta),
            "{name} is a frozen read-only array with {} entries, so freezing it \
                 before the programs load makes BPF_PROG_LOAD fail with ENOTSUPP",
            meta.max_entries
        );
    }
    // Pinned, not derived: bumping a max_entries from 1, or adding a
    // read-only array, silently moves a map across this boundary. Making
    // that edit fail here forces it to be a deliberate one.
    let deferred: Vec<&str> = BASE_POLICY_MAPS
        .iter()
        .filter(|(name, meta)| defers_freeze_until_loaded(name, meta))
        .map(|(name, _)| *name)
        .collect();
    assert_eq!(
        deferred,
        [
            "CONFIG",
            "DESCRIPTORS",
            TAIL_POLICY_MAP,
            "OBJECT_DESCRIPTORS"
        ]
    );
    // PAIR_CALLS is the only feature map populated after the load, so it
    // is the only one that defers its freeze past publication.
    let deferred_feature: Vec<&str> = FEATURE_POLICY_MAPS
        .iter()
        .filter(|(name, meta)| defers_freeze_until_loaded(name, meta))
        .map(|(name, _)| *name)
        .collect();
    assert_eq!(deferred_feature, [PAIR_POLICY_MAP]);
}

#[test]
fn dynamic_export_sequence_retains_partial_success_and_cleans_up_once() {
    let mut failed = DynamicAttachEvidence::default();
    let mut state = Vec::new();
    assert_eq!(
        attach_dynamic_export_with(
            &mut state,
            &mut failed,
            false,
            |state, is_return| {
                state.push(if is_return { "return" } else { "entry" });
                Err::<u8, _>("return failed")
            },
            |state, _| state.push("cleanup"),
        ),
        Err("return failed")
    );
    assert!(!failed.perf_successful());
    assert!(!failed.multi_successful());
    assert_eq!(state, ["return"]);

    let mut evidence = DynamicAttachEvidence::default();
    state.clear();
    assert_eq!(
        attach_dynamic_export_with(
            &mut state,
            &mut evidence,
            true,
            |state, is_return| {
                state.push(if is_return { "return" } else { "entry" });
                if is_return {
                    Ok(1)
                } else {
                    Err("entry failed")
                }
            },
            |state, _| state.push("cleanup"),
        ),
        Err("entry failed")
    );
    assert_eq!(state, ["return", "entry", "cleanup"]);
    assert!(!evidence.perf_successful());
    assert!(evidence.multi_successful());
}

#[test]
fn individual_dynamic_attach_records_lifetime_success() {
    let mut evidence = DynamicAttachEvidence::default();
    let mut state = ();
    assert_eq!(
        record_dynamic_attach_with(&mut state, &mut evidence, false, |_| Ok::<_, &str>(2)),
        Ok(2)
    );
    assert!(evidence.perf_successful());
    assert!(!evidence.multi_successful());
}

/// The mechanisms label must name the attach type that actually armed
/// each dynamic probe: perf singles stay `per-offset`, uprobe-multi
/// links join `uprobe-multi`. One sticky bit cannot say which.
#[test]
fn dynamic_attach_evidence_splits_perf_from_multi() {
    let mut evidence = DynamicAttachEvidence::default();
    let mut state = ();
    assert!(!evidence.perf_successful());
    assert!(!evidence.multi_successful());
    assert_eq!(
        record_dynamic_attach_with(&mut state, &mut evidence, false, |_| Ok::<_, &str>(2)),
        Ok(2)
    );
    assert!(evidence.perf_successful());
    assert!(!evidence.multi_successful());
    assert_eq!(
        record_dynamic_attach_with(&mut state, &mut evidence, true, |_| Ok::<_, &str>(3)),
        Ok(3)
    );
    assert!(evidence.perf_successful());
    assert!(evidence.multi_successful());
}
use p11scope_ebpf_common::{ARG_NONE, SlotSemantics};
use std::io;
