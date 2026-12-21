
#[test]
fn missing_marker_storage_refuses_instead_of_defaulting() {
    // N11: a missing marker row has no admission to read back
    // (missing/busy/unreadable is not clean zero) — the
    // production reader refuses it; a present row passes through.
    assert!(matches!(
        super::marker_row_or_refuse(None),
        Err(super::BirthRowError::Unreadable)
    ));
    let row = p11scope_ebpf_common::InstanceRecord {
        slot_plus1: [1, 0, 0, 0, 0, 0, 0, 0],
        epoch: [0; 8],
        flags: 0,
        exec_attach_gen: 0,
        journal_bootstrap: 0,
    };
    let back = super::marker_row_or_refuse(Some(row)).expect("present row passes");
    assert_eq!(back.slot_plus1[0], 1);
    assert_eq!(back.exec_attach_gen, 0);
}

#[test]
fn loader_only_doctor_result_carries_no_marker_flag() {
    // 6.05 step 2 negative twin (loader-only doctor): the doctor's
    // target-availability preflight reads no marker row, observes no
    // birth and publishes no marker flag. A loader-only doctor result
    // must never be mistaken for birth evidence: no marker word,
    // birth observation or native birth leaf is referenced.
    let doctor = std::fs::read_to_string("src/doctor.rs").expect("doctor source reads");
    for linkage in [
        "journal_bootstrap",
        "observe_exec_birth",
        "observe_retained_birth",
        "BirthAdmissionBinding",
        "MARKER_READY",
        "MARKER_DIRTY",
        "ready_word",
        "p11_instance_exec_birth",
        "p11_instance_scope_gap",
        "JOURNAL_MARKER_CTL",
        "MARKER_UNPUBLISHED",
        "MarkerRead",
        "read_word",
        "MARKER_ADMIT_CAP",
        "JournalAdmissionControl",
    ] {
        assert!(
            !doctor.contains(linkage),
            "loader-only doctor must not reference {linkage}"
        );
    }
}

#[test]
fn attach_mint_is_native_monotonic_and_exact() {
    // C1: production closure mints from the mmapable attach cell
    // (the cell BPF stamps into exec records), never the interim
    // userspace counter. The CAS core mints 1, 2, ... from zero
    // and never invents a generation under contention. Eight failed CAS
    // attempts may refuse; a caller must not assume every mint succeeds.
    use std::sync::atomic::{AtomicU64, Ordering};
    let cell = AtomicU64::new(0);
    assert_eq!(super::mint_attach_cell(&cell).unwrap(), 1);
    assert_eq!(super::mint_attach_cell(&cell).unwrap(), 2);
    assert_eq!(cell.load(Ordering::SeqCst), 2);
    let exhausted = AtomicU64::new(u64::MAX - 1);
    assert_eq!(super::mint_attach_cell(&exhausted).unwrap(), u64::MAX);
    for _ in 0..2 {
        assert_eq!(
            super::mint_attach_cell(&exhausted).unwrap_err().to_string(),
            "attach generation exhausted"
        );
        assert_eq!(exhausted.load(Ordering::SeqCst), u64::MAX);
    }
    let cell = std::sync::Arc::new(AtomicU64::new(0));
    let start = std::sync::Arc::new(std::sync::Barrier::new(4));
    let mut handles = Vec::new();
    for _ in 0..4 {
        let shared = cell.clone();
        let start = start.clone();
        handles.push(std::thread::spawn(move || {
            let mut minted = Vec::new();
            let mut refused = 0;
            start.wait();
            for _ in 0..250 {
                match super::mint_attach_cell(&shared) {
                    Ok(generation) => minted.push(generation),
                    Err(error) => {
                        assert_eq!(error.to_string(), "attach generation contention");
                        refused += 1;
                    }
                }
            }
            assert!(minted.windows(2).all(|pair| pair[0] < pair[1]));
            (minted, refused)
        }));
    }
    let mut all = Vec::new();
    let mut refused = 0;
    for handle in handles {
        let (minted, refusals) = handle.join().unwrap();
        all.extend(minted);
        refused += refusals;
    }
    assert!(!all.is_empty());
    assert_eq!(all.len() + refused, 1000);
    all.sort_unstable();
    assert_eq!(all, (1..=all.len() as u64).collect::<Vec<_>>());
    assert_eq!(cell.load(Ordering::SeqCst), all.len() as u64);
}

#[test]
fn attach_mint_maps_the_mmapable_cell() {
    // C1: the mmapable wrapper mints through a shared mapping at
    // the attach cell (a file-backed page stands in for the BPF
    // array; only the fd source is live-only).
    use std::os::fd::AsFd;
    let file = tempfile::tempfile().unwrap();
    file.set_len(4096).unwrap();
    let first = super::fetch_add_mmapped_attach(file.as_fd()).unwrap();
    let second = super::fetch_add_mmapped_attach(file.as_fd()).unwrap();
    assert_eq!((first, second), (1, 2));
}

#[test]
fn birth_row_reads_share_the_checked_custody() {
    // C1: the production row source reads through the SAME pin the
    // observation checks — a live pin yields its pidfd, while a
    // pidfd-less (proc-fallback) pin refuses instead of reading
    // through any substituted fd.
    let live = crate::process::PidPin::open(std::process::id()).unwrap();
    assert!(super::birth_rows_pidfd(&live).is_ok());
    let fallback = crate::process::PidPin::test_proc_only(std::process::id());
    assert!(matches!(
        super::birth_rows_pidfd(&fallback),
        Err(super::BirthRowError::Unreadable)
    ));
}

fn healthy_hook_stats() -> Vec<(&'static str, super::HookStats)> {
    let names: Vec<&'static str> = super::INSTANCE_PROGRAMS
        .iter()
        .map(|(name, _)| *name)
        .collect();
    healthy_hook_stats_for(&names)
}

fn healthy_hook_stats_for(names: &[&'static str]) -> Vec<(&'static str, super::HookStats)> {
    names
        .iter()
        .enumerate()
        .map(|(index, name)| {
            let mut info = super::ProgInfoPrefix {
                head: [0; 192],
                run_time_ns: 0,
                run_cnt: 0,
                recursion_misses: 0,
            };
            info.head[4..8].copy_from_slice(&(index as u32 + 1).to_ne_bytes());
            (*name, super::decode_prog_stats(&info, 216).unwrap())
        })
        .collect()
}

#[test]
fn hook_health_accepts_the_resolved_mmap_set() {
    let names: Vec<&'static str> = super::active_instance_programs(super::HookTargets {
        copy: super::CopyVmaTarget::Legacy,
        exec: super::ExecReleaseTarget::ExecMmap,
    })
    .iter()
    .map(|(program, _)| *program)
    .collect();
    assert_eq!(names[3], super::EXEC_RELEASE_MMAP_PROGRAM);
    let stats = healthy_hook_stats_for(&names);
    let expected = stats
        .iter()
        .map(|(name, stats)| (*name, stats.program_id))
        .collect();
    super::validate_hook_health_with(4, Some(&expected), || Ok("1".into()), || Ok(stats))
        .expect("the resolved mmap set validates against its load baseline");
}

#[test]
fn hook_health_accepts_every_resolved_hook_set() {
    use super::{CopyVmaTarget, ExecReleaseTarget, HookTargets};
    for copy in [CopyVmaTarget::Legacy, CopyVmaTarget::FuncRet] {
        for exec in [
            ExecReleaseTarget::ExecMmRelease,
            ExecReleaseTarget::ExecMmap,
        ] {
            let names: Vec<&'static str> =
                super::active_instance_programs(HookTargets { copy, exec })
                    .iter()
                    .map(|(program, _)| *program)
                    .collect();
            assert_eq!(
                names[2],
                if copy == CopyVmaTarget::FuncRet {
                    super::COPY_VMA_RET_PROGRAM
                } else {
                    "p11_inst_vma_copy"
                }
            );
            assert_eq!(
                names[3],
                if exec == ExecReleaseTarget::ExecMmap {
                    super::EXEC_RELEASE_MMAP_PROGRAM
                } else {
                    "p11_image_exec_release"
                }
            );
            let stats = healthy_hook_stats_for(&names);
            let expected = stats
                .iter()
                .map(|(name, stats)| (*name, stats.program_id))
                .collect();
            super::validate_hook_health_with(4, Some(&expected), || Ok("1".into()), || Ok(stats))
                .unwrap_or_else(|error| {
                    panic!("the resolved {copy:?}/{exec:?} set validates: {error:#}")
                });
        }
    }
}

#[test]
fn production_program_info_refuses_shortened_statistics() {
    let info = super::ProgInfoPrefix {
        head: [0; 192],
        run_time_ns: 0,
        run_cnt: 0,
        recursion_misses: 0,
    };
    for length in [0, 192, 208, 215] {
        assert!(super::decode_prog_stats(&info, length).is_err());
    }
    assert!(super::decode_prog_stats(&info, 216).is_ok());
}

/// Run the stepped audit to its verdict over scripted reads,
/// counting the native reads each step starts.
fn stepped_audit(
    coverage: &super::super::image_query::CoverageControl,
    stats: &[(&'static str, super::HookStats)],
    baseline: u64,
    sticky: u64,
    fault: u64,
    link_count: usize,
    ftrace: &str,
) -> (crate::semantic_capture::HealthStep, Vec<usize>) {
    use crate::semantic_capture::{HealthStep, HealthWalk};
    let expected = healthy_hook_stats()
        .into_iter()
        .map(|(name, stats)| (name, stats.program_id))
        .collect();
    let names: Vec<&'static str> = super::INSTANCE_PROGRAMS
        .iter()
        .map(|(name, _)| *name)
        .collect();
    let mut walk = HealthWalk::default();
    let mut reads = Vec::new();
    loop {
        let count = std::cell::Cell::new(0);
        let step = super::audit_image_hooks_step_with(
            coverage,
            true,
            link_count,
            &expected,
            &names,
            &mut walk,
            || {
                count.set(count.get() + 1);
                Ok(ftrace.into())
            },
            |name| {
                count.set(count.get() + 1);
                stats
                    .iter()
                    .find(|(known, _)| *known == name)
                    .map(|(_, stats)| *stats)
                    .ok_or_else(|| anyhow::anyhow!("no statistics"))
            },
            |_| Ok(baseline),
            || {
                count.set(count.get() + 1);
                Ok(sticky)
            },
            || {
                count.set(count.get() + 1);
                Ok(fault)
            },
        );
        reads.push(count.get());
        if step != HealthStep::More {
            return (step, reads);
        }
        assert!(reads.len() <= 8, "the stepped audit ends");
    }
}

/// The stepped cadence audit starts at most one native read per
/// step, accepts the healthy set, reports grown misses as a move
/// without raising, and latches coverage on every audit failure.
#[test]
fn production_stepped_hook_audit_reads_once_per_step() {
    use crate::semantic_capture::HealthStep;
    let coverage = super::super::image_query::CoverageControl::test_owner(true);
    let (step, reads) = stepped_audit(&coverage, &healthy_hook_stats(), 0, 0, 3, 4, "1");
    assert_eq!(
        step,
        HealthStep::Read {
            fault: 3,
            sticky: 0
        }
    );
    assert_eq!(reads, vec![1; 7], "one native read per step");
    assert!(coverage.enabled());
    let mut grown = healthy_hook_stats();
    grown[0].1.recursion_misses = 1;
    let (step, _) = stepped_audit(&coverage, &grown, 0, 0, 3, 4, "1");
    assert_eq!(step, HealthStep::Moved, "a grown miss is left to the tick");
    assert!(coverage.enabled(), "a move is not a failure");
    for case in 0..6 {
        let coverage = super::super::image_query::CoverageControl::test_owner(true);
        let mut stats = healthy_hook_stats();
        let (mut baseline, mut sticky, mut fault, mut links, mut ftrace) = (0, 0, 0, 4, "1");
        match case {
            0 => ftrace = "0",
            1 => links = 3,
            2 => stats[1].1.program_id += 100,
            3 => sticky = 1,
            4 => fault = u64::from(u32::MAX) + 1,
            _ => {
                // A regressed miss counter.
                baseline = 2;
            }
        }
        let (step, _) = stepped_audit(&coverage, &stats, baseline, sticky, fault, links, ftrace);
        assert_eq!(step, HealthStep::Failed, "stepped case {case} was accepted");
        assert!(!coverage.enabled(), "stepped case {case} latches coverage");
    }
    let mut exec = healthy_hook_stats();
    exec[3].1.recursion_misses = 1;
    let coverage = super::super::image_query::CoverageControl::test_owner(true);
    let (step, _) = stepped_audit(&coverage, &exec, 0, 0, 0, 4, "1");
    assert_eq!(
        step,
        HealthStep::Failed,
        "an exec-release miss is permanent"
    );
    assert!(!coverage.enabled());
}

#[test]
fn production_hook_health_failures_permanently_latch_coverage() {
    let expected = healthy_hook_stats()
        .into_iter()
        .map(|(name, stats)| (name, stats.program_id))
        .collect();
    for case in 0..11 {
        let coverage = super::super::image_query::CoverageControl::test_owner(true);
        let mut stats = healthy_hook_stats();
        if case == 3 {
            stats.pop();
        }
        if case == 4 {
            stats[0].1.program_id += 100;
        }
        if case == 5 {
            stats[0].1.program_id = 0;
        }
        let result = super::audit_image_hooks_with(
            &coverage,
            case != 7,
            if case == 6 { 3 } else { 4 },
            &expected,
            || {
                if case == 0 {
                    Err(anyhow::anyhow!("unreadable ftrace"))
                } else {
                    Ok(if case == 1 { "0" } else { "1" }.into())
                }
            },
            || {
                if case == 2 {
                    Err(anyhow::anyhow!("unreadable program info"))
                } else {
                    Ok(stats)
                }
            },
            || {
                if case == 10 {
                    coverage.fail();
                }
                Ok((
                    u64::from(case == 8),
                    if case == 9 {
                        u64::from(u32::MAX) + 1
                    } else {
                        0
                    },
                ))
            },
            &mut std::collections::BTreeMap::new(),
            || Ok(1),
        );
        assert!(result.is_err(), "health case {case} was accepted");
        assert!(!coverage.enabled());
        assert!(coverage.enable().is_err());
    }
    // A recursion-miss counter that runs backwards, or a fault raise
    // that fails, cannot be scoped and still latches permanently.
    for regressed in [true, false] {
        let coverage = super::super::image_query::CoverageControl::test_owner(true);
        let mut misses = std::collections::BTreeMap::new();
        let mut stats = healthy_hook_stats();
        stats[0].1.recursion_misses = 1;
        if regressed {
            misses.insert(stats[0].0, 2);
        }
        assert!(
            super::audit_image_hooks_with(
                &coverage,
                true,
                4,
                &expected,
                || Ok("1".into()),
                || Ok(stats),
                || Ok((0, 0)),
                &mut misses,
                || Err(anyhow::anyhow!("unwritable fault cell")),
            )
            .is_err()
        );
        // Ordinary fault values are separate; a later reset never re-enables.
        assert!(
            super::audit_image_hooks_with(
                &coverage,
                true,
                4,
                &expected,
                || Ok("1".into()),
                || Ok(healthy_hook_stats()),
                || Ok((0, 0)),
                &mut std::collections::BTreeMap::new(),
                || Ok(1),
            )
            .is_err()
        );
        assert!(coverage.enable().is_err());
    }
}

/// A hook recursion miss (a preempted trampoline on a busy host) is a
/// scoped fault: the audit raises the fault era so no call stamped
/// across the miss can join, and coverage stays enabled so later
/// calls re-prove instead of shedding for the rest of the capture.
#[test]
fn production_hook_recursion_misses_raise_the_fault_era_without_latching() {
    let expected: std::collections::BTreeMap<_, _> = healthy_hook_stats()
        .into_iter()
        .map(|(name, stats)| (name, stats.program_id))
        .collect();
    // The exec-release hook (index 3) keeps the permanent latch; see
    // `production_exec_release_hook_misses_still_latch_coverage`.
    for missed in 0..super::INSTANCE_PROGRAMS.len() - 1 {
        let coverage = super::super::image_query::CoverageControl::test_owner(true);
        let mut misses = std::collections::BTreeMap::new();
        let raises = std::cell::Cell::new(0);
        let mut audit = |count: u64| {
            let mut stats = healthy_hook_stats();
            stats[missed].1.recursion_misses = count;
            super::audit_image_hooks_with(
                &coverage,
                true,
                4,
                &expected,
                || Ok("1".into()),
                || Ok(stats),
                || Ok((0, raises.get())),
                &mut misses,
                || {
                    raises.set(raises.get() + 1);
                    Ok(raises.get())
                },
            )
        };
        assert!(audit(0).is_ok());
        assert_eq!(raises.get(), 0, "no miss, no fault");
        let result = audit(1);
        assert!(
            result.is_ok(),
            "a recursion miss is not a coverage failure: {result:?}"
        );
        assert_eq!(raises.get(), 1, "a new miss raises the fault era once");
        assert!(audit(1).is_ok());
        assert_eq!(raises.get(), 1, "an unchanged count raises nothing");
        assert!(audit(5).is_ok());
        assert_eq!(raises.get(), 2, "each later growth raises again");
        assert!(coverage.enabled(), "coverage survives recursion misses");
    }
}

/// BPF treats a lost exec invalidation as permanent, so a miss on the
/// exec-release hook (either variant) still latches coverage off.
#[test]
fn production_exec_release_hook_misses_still_latch_coverage() {
    for exec in [
        super::INSTANCE_PROGRAMS[3].0,
        super::EXEC_RELEASE_MMAP_PROGRAM,
    ] {
        let mut names: Vec<&'static str> = super::INSTANCE_PROGRAMS
            .iter()
            .map(|(name, _)| *name)
            .collect();
        names[3] = exec;
        let expected: std::collections::BTreeMap<_, _> = healthy_hook_stats_for(&names)
            .into_iter()
            .map(|(name, stats)| (name, stats.program_id))
            .collect();
        let coverage = super::super::image_query::CoverageControl::test_owner(true);
        let mut stats = healthy_hook_stats_for(&names);
        stats[3].1.recursion_misses = 1;
        let raises = std::cell::Cell::new(0);
        let result = super::audit_image_hooks_with(
            &coverage,
            true,
            4,
            &expected,
            || Ok("1".into()),
            || Ok(stats),
            || Ok((0, 0)),
            &mut std::collections::BTreeMap::new(),
            || {
                raises.set(raises.get() + 1);
                Ok(1)
            },
        );
        assert!(result.is_err(), "{exec}: an exec-release miss latches");
        assert_eq!(raises.get(), 0);
        assert!(!coverage.enabled());
        assert!(coverage.enable().is_err());
    }
}

#[test]
fn optional_hook_load_refusal_never_attaches_and_complete_load_waits_for_activation() {
    for fail in 0..=super::INSTANCE_PROGRAMS.len() {
        let coverage = super::super::image_query::CoverageControl::test_owner(false);
        let mut calls = Vec::new();
        let mut loaded_count = 0;
        let prepared = super::load_instance_programs_with(
            &mut calls,
            super::HookTargets {
                copy: super::CopyVmaTarget::Legacy,
                exec: super::ExecReleaseTarget::ExecMmRelease,
            },
            |calls, program, _| {
                assert!(calls.iter().all(|(operation, _)| *operation == "load"));
                calls.push(("load", program));
                if loaded_count == fail {
                    anyhow::bail!("owned load refusal: {program}");
                }
                loaded_count += 1;
                Ok(loaded_count as u32)
            },
        );
        assert!(!coverage.enabled());
        let health_called = std::cell::Cell::new(false);
        let result = super::activate_image_coverage_with(&coverage, None, || {
            let loaded = prepared?;
            let expected = loaded.program_ids.clone();
            super::attach_loaded_instance_programs_with(
                loaded,
                &mut calls,
                |calls, program, _| {
                    assert_eq!(loaded_count, super::INSTANCE_PROGRAMS.len());
                    calls.push(("attach", program));
                    Ok(())
                },
            )?;
            health_called.set(true);
            super::validate_hook_health_with(
                super::INSTANCE_PROGRAMS.len(),
                Some(&expected),
                || Ok("1".into()),
                || Ok(healthy_hook_stats()),
            )
        });
        if fail < super::INSTANCE_PROGRAMS.len() {
            assert_eq!(
                result.unwrap_err().to_string(),
                format!("owned load refusal: {}", super::INSTANCE_PROGRAMS[fail].0)
            );
            assert_eq!(calls.len(), fail + 1);
            assert!(!health_called.get());
            assert!(!coverage.enabled());
            assert!(coverage.enable().is_err());
        } else {
            assert_eq!(result.unwrap().len(), super::INSTANCE_PROGRAMS.len());
            assert_eq!(calls.len(), super::INSTANCE_PROGRAMS.len() * 2);
            assert!(health_called.get());
            assert!(coverage.enabled());
        }
    }
}

#[test]
fn loaded_hook_identity_change_refuses_activation_before_enable() {
    let coverage = super::super::image_query::CoverageControl::test_owner(false);
    let mut next = 0;
    let loaded = super::load_instance_programs_with(
        &mut next,
        super::HookTargets {
            copy: super::CopyVmaTarget::Legacy,
            exec: super::ExecReleaseTarget::ExecMmRelease,
        },
        |next, _, _| {
            *next += 1;
            Ok(*next)
        },
    )
    .unwrap();
    let expected = loaded.program_ids.clone();
    let result = super::activate_image_coverage_with(&coverage, None, || {
        super::attach_loaded_instance_programs_with(loaded, &mut (), |_, _, _| Ok(()))?;
        let mut stats = healthy_hook_stats();
        stats[3].1.program_id += 100;
        super::validate_hook_health_with(
            super::INSTANCE_PROGRAMS.len(),
            Some(&expected),
            || Ok("1".into()),
            || Ok(stats),
        )
    });
    assert_eq!(
        result.unwrap_err().to_string(),
        "image hook identity changed"
    );
    assert!(!coverage.enabled());
    assert!(coverage.enable().is_err());
}

#[test]
fn production_activation_requires_query_all_hooks_and_healthy_reads() {
    for case in 0..4 {
        let coverage = super::super::image_query::CoverageControl::test_owner(false);
        let called = std::cell::Cell::new(false);
        let result = super::activate_image_coverage_with(
            &coverage,
            (case == 0).then_some("iterator verifier refusal"),
            || {
                called.set(true);
                if case == 1 {
                    anyhow::bail!("partial hook load/attach");
                }
                super::validate_hook_health_with(
                    if case == 2 { 3 } else { 4 },
                    None,
                    || Ok("1".into()),
                    || Ok(healthy_hook_stats()),
                )
            },
        );
        if case == 3 {
            assert_eq!(result.unwrap().len(), 4);
            assert!(coverage.enabled());
        } else {
            assert!(result.is_err());
            assert!(!coverage.enabled());
            assert!(coverage.enable().is_err());
        }
        assert_eq!(called.get(), case != 0);
    }
}

/// A prepare refusal (LTO-unverifiable kernels, aggregate sessions)
/// records its reason and leaves coverage disabled (never-active),
/// never failed: only a mid-run failure fails coverage. The BPF
/// join gate consults exactly this distinction.
#[test]
fn prepare_refusal_records_reason_and_leaves_coverage_disabled() {
    let coverage = super::super::image_query::CoverageControl::test_owner(false);
    let mut tracking = super::InstanceTracking::default();
    super::apply_prepare_refusal(
        &coverage,
        &mut tracking,
        super::InstanceHooksCause::KernelConfigUnreadable,
        "instance continuity hooks refused: test refusal".to_string(),
    );
    assert_eq!(
        tracking.refused(),
        Some("instance continuity hooks refused: test refusal")
    );
    assert_eq!(
        tracking.refused_cause(),
        Some(super::InstanceHooksCause::KernelConfigUnreadable)
    );
    assert!(
        coverage.enable().is_ok(),
        "a prepare refusal must leave coverage disabled, not failed"
    );
}

#[test]
fn watched_file_retains_unlinked_original_and_rejects_replacement() {
    use crate::discovery::identity::test_fixture::real_scan_pin;
    use std::os::unix::fs::MetadataExt as _;
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("provider");
    std::fs::write(&path, b"original bytes").unwrap();
    let pins = real_scan_pin(&path, None, 1, "original-digest");
    let object = pins.pinned().next().unwrap().id;
    let original = pins.file_for(object).unwrap().metadata().unwrap();
    let watched = super::WatchedFile {
        file_slot: 0,
        maps_keys: pins.raw_keys_for(object),
        identity: crate::discovery::instances::MappedFileIdentity {
            dev: original.dev(),
            ino: original.ino(),
        },
        target: pins.retain_inventory_target(object).unwrap(),
    };
    let scan_owner = watched.clone();
    drop(pins);
    assert!(watched.check_unchanged().unwrap());
    assert!(scan_owner.check_unchanged().unwrap());
    std::fs::remove_file(&path).unwrap();
    std::fs::write(&path, b"replacement bytes").unwrap();
    let retained = scan_owner.target.retirement_lease();
    assert_eq!(retained.metadata().unwrap().ino(), original.ino());
    assert_ne!(std::fs::metadata(&path).unwrap().ino(), original.ino());
    // Unlink changed the original's ctime. Never authorize the replacement
    // merely because it occupies the old pathname.
    assert!(!scan_owner.check_unchanged().unwrap());
    assert!(!watched.check_unchanged().unwrap());
}

fn exec_release_btf_fixture(header_len: u32, string_gap: usize) -> Vec<u8> {
    let strings = b"\0task_struct\0mm_struct\0exec_mm_release\0";
    let words = [
        1,
        4 << 24,
        1, // task_struct
        0,
        2 << 24,
        1, // pointer to task
        13,
        4 << 24,
        1, // mm_struct
        0,
        2 << 24,
        3, // pointer to mm
        0,
        (13 << 24) | 2,
        0,
        0,
        2,
        0,
        4, // two-argument void proto
        23,
        (12 << 24) | 1,
        5, // externally defined function
    ];
    let types: Vec<u8> = words.into_iter().flat_map(u32::to_le_bytes).collect();
    let mut bytes = vec![0x9f, 0xeb, 1, 0];
    for word in [
        header_len,
        0,
        types.len() as u32,
        types.len() as u32 + string_gap as u32,
        strings.len() as u32,
    ] {
        bytes.extend(word.to_le_bytes());
    }
    bytes.resize(header_len as usize, 0xa5);
    bytes.extend(types);
    bytes.resize(bytes.len() + string_gap, 0x5a);
    bytes.extend(strings);
    bytes
}

/// BTF blob carrying both exec-release hook families: the legacy
/// `exec_mm_release` void(task_struct *, mm_struct *) shape and the 7.3+
/// `exec_mmap` int(linux_binprm *) shape. The flags select which FUNC
/// records exist; shared types are always present with stable ids.
fn exec_hook_btf_fixture(
    with_legacy: bool,
    with_mmap: bool,
    header_len: u32,
    string_gap: usize,
) -> Vec<u8> {
    let strings = b"\0task_struct\0mm_struct\0linux_binprm\0exec_mm_release\0exec_mmap\0int\0";
    let words = [
        1,
        4 << 24,
        1, // task_struct
        0,
        2 << 24,
        1, // pointer to task
        13,
        4 << 24,
        1, // mm_struct
        0,
        2 << 24,
        3, // pointer to mm
        0,
        (13 << 24) | 2,
        0,
        0,
        2,
        0,
        4, // two-argument void proto
        23,
        4 << 24,
        1, // linux_binprm
        0,
        2 << 24,
        6, // pointer to bprm
        62,
        1 << 24,
        4,
        0x0100_0020, // signed 32-bit int
        0,
        (13 << 24) | 1,
        8,
        0,
        7, // one-argument int proto
    ];
    let mut types: Vec<u8> = words.into_iter().flat_map(u32::to_le_bytes).collect();
    if with_legacy {
        for word in [36u32, (12 << 24) | 1, 5] {
            types.extend(word.to_le_bytes());
        }
    }
    if with_mmap {
        for word in [52u32, (12 << 24) | 1, 9] {
            types.extend(word.to_le_bytes());
        }
    }
    let mut bytes = vec![0x9f, 0xeb, 1, 0];
    for word in [
        header_len,
        0,
        types.len() as u32,
        types.len() as u32 + string_gap as u32,
        strings.len() as u32,
    ] {
        bytes.extend(word.to_le_bytes());
    }
    bytes.resize(header_len as usize, 0xa5);
    bytes.extend(types);
    bytes.resize(bytes.len() + string_gap, 0x5a);
    bytes.extend(strings);
    bytes
}

fn resolve_fixture(bytes: Vec<u8>) -> Result<super::ExecReleaseTarget, String> {
    use super::super::host_btf;
    let cell = std::sync::OnceLock::new();
    let host = host_btf::cached(&cell, || Ok(bytes)).map_err(|error| error.to_string())?;
    super::resolve_exec_release_target(host, host.btf()).map_err(|error| error.to_string())
}

#[test]
fn resolver_prefers_legacy_when_present() {
    for (legacy, mmap) in [(true, false), (true, true)] {
        let bytes = exec_hook_btf_fixture(legacy, mmap, 24, 0);
        assert_eq!(
            resolve_fixture(bytes).unwrap(),
            super::ExecReleaseTarget::ExecMmRelease
        );
    }
}

#[test]
fn resolver_selects_mmap_without_legacy() {
    let bytes = exec_hook_btf_fixture(false, true, 24, 0);
    assert_eq!(
        resolve_fixture(bytes).unwrap(),
        super::ExecReleaseTarget::ExecMmap
    );
}

#[test]
fn resolver_refuses_without_either_hook() {
    let bytes = exec_hook_btf_fixture(false, false, 24, 0);
    assert_eq!(
        resolve_fixture(bytes).unwrap_err(),
        "no exact exec-release hook: exec_mm_release must be void(task_struct *, mm_struct *) or exec_mmap must be int(linux_binprm *)"
    );
}
