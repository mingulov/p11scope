//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/attach/pid_continuity.rs

use super::*;
use crate::discovery::identity::{PinnedObjectId, test_fixture};
use p11scope_ebpf_common::SlotSemantics;
use p11scope_providers::guard::Hook;
use scopekit_elf::ElfAbi;
use std::fs::File;

pub(in crate::attach) fn fixture() -> (tempfile::TempDir, PinnedObjects, RetainedStaticTarget) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("provider");
    std::fs::write(&path, b"held provider bytes").unwrap();
    let pins = test_fixture::real_scan_pin(&path, None, 1, test_fixture::SHA);
    let object = pins.pinned().next().unwrap().id;
    let slot = Slot {
        index: 0,
        descriptor_index: 0,
        object,
        object_path: path.to_str().unwrap().into(),
        file_offset: 0x10,
        names: vec!["C_Sign".into()],
        aliased: false,
        semantics: SlotSemantics::COUNT_ONLY,
        semantic_authorized: false,
        semantic_ambiguous: false,
        fork_safe: false,
        module_ids: vec![crate::plan::ModuleId(0)],
    };
    let target = RetainedStaticTarget {
        path: pins.attach_path_for(object).unwrap(),
        held: Some(pins.retain_inventory_target(object).unwrap()),
        slot,
        abi: ElfAbi::Lp64,
    };
    (dir, pins, target)
}

pub(in crate::attach) fn pair(book: &mut PairBook) -> Vec<RegisteredLink> {
    ["p11_return", "p11_entry"]
        .into_iter()
        .map(|program| RegisteredLink::MultiUProbe {
            program,
            slots: vec![0],
            fds: vec![Hook::unguarded(File::open("/dev/null").unwrap())],
            registration: book.register(),
        })
        .collect()
}

#[test]
fn pid_continuity_requires_current_registered_pair_and_exact_target() {
    let (_dir, pins, target) = fixture();
    let slot = target.slot.clone();
    let retained = BTreeMap::from([(0, target)]);
    let mut book = PairBook::default();
    let links = pair(&mut book);
    let sides = BTreeSet::from([(0, ProbeSide::Return), (0, ProbeSide::Entry)]);
    book.seal(
        &[AttachRound {
            slots: vec![0],
            started_ns: Some(10),
            last_call_ns: Some(20),
        }],
        Some(AttachBaseline { loss: 7, fault: 0 }),
        Some(0),
        &links,
        &sides,
        &retained,
        || Some(30),
    );
    assert!(
        book.stamp_for(&slot, &pins, &links, &sides, &retained)
            .is_some(),
        "both concrete current registrations and the exact held target must publish a generation"
    );
    assert!(
        book.stamp_for(&slot, &pins, &links[..1], &sides, &retained)
            .is_none()
    );
    let mut changed = slot.clone();
    changed.descriptor_index = 1;
    assert!(
        book.stamp_for(&changed, &pins, &links, &sides, &retained)
            .is_none()
    );
    changed = slot.clone();
    changed.file_offset += 1;
    assert!(
        book.stamp_for(&changed, &pins, &links, &sides, &retained)
            .is_none()
    );
    changed = slot.clone();
    changed.object = PinnedObjectId(u32::MAX);
    assert!(
        book.stamp_for(&changed, &pins, &links, &sides, &retained)
            .is_none()
    );
    let replacement = pair(&mut book);
    assert!(
        book.stamp_for(&slot, &pins, &replacement, &sides, &retained)
            .is_none()
    );
    let mut empty = pair(&mut book);
    if let RegisteredLink::MultiUProbe { fds, .. } = &mut empty[0] {
        fds.clear();
    }
    assert!(
        book.stamp_for(&slot, &pins, &empty, &sides, &retained)
            .is_none()
    );
    let mut ambiguous = pair(&mut book);
    ambiguous.push(pair(&mut book).remove(0));
    assert!(
        book.stamp_for(&slot, &pins, &ambiguous, &sides, &retained)
            .is_none()
    );
    let mut changed_retained = BTreeMap::from([(0, retained[&0].clone())]);
    changed_retained.get_mut(&0).unwrap().abi = ElfAbi::Ilp32;
    assert!(
        book.stamp_for(&slot, &pins, &links, &sides, &changed_retained)
            .is_none()
    );
    assert!(
        book.stamp_for(&slot, &pins, &links, &BTreeSet::new(), &retained)
            .is_none()
    );
}

#[test]
fn pid_continuity_metrics_retains_the_same_open_file() {
    use std::os::unix::fs::FileExt as _;
    let (dir, pins, target) = fixture();
    let lease = target.held.as_ref().unwrap().retirement_lease();
    let shared = target.clone();
    assert!(std::sync::Arc::ptr_eq(
        &lease,
        &shared.held.as_ref().unwrap().retirement_lease()
    ));
    let slot = target.slot.clone();
    let mut book = PairBook::default();
    let links = pair(&mut book);
    let sides = BTreeSet::from([(0, ProbeSide::Entry), (0, ProbeSide::Return)]);
    let retained = BTreeMap::from([(0, target)]);
    book.seal(
        &[AttachRound {
            slots: vec![0],
            started_ns: Some(10),
            last_call_ns: Some(20),
        }],
        Some(AttachBaseline { loss: 3, fault: 0 }),
        Some(0),
        &links,
        &sides,
        &retained,
        || Some(30),
    );
    assert!(
        book.stamp_for(&slot, &pins, &links, &sides, &retained)
            .is_some()
    );
    drop(pins);
    let path = dir.path().join("provider");
    std::fs::rename(&path, dir.path().join("retired-provider")).unwrap();
    std::fs::write(&path, b"replacement bytes!").unwrap();
    let later = test_fixture::real_scan_pin(&path, None, 1, test_fixture::SHA);
    let mut bytes = [0u8; 19];
    assert_eq!(lease.read_at(&mut bytes, 0).unwrap(), 19);
    assert_eq!(&bytes, b"held provider bytes");
    assert!(
        shared
            .held
            .as_ref()
            .unwrap()
            .sameness_in(&later, later.pinned().next().unwrap().id)
            == scopekit_identity::file::Sameness::Different
    );
    assert!(
        book.stamp_for(&slot, &later, &links, &sides, &retained)
            .is_none()
    );
}

#[test]
fn pid_continuity_refuses_bad_time_loss_fault_and_serial() {
    let (_dir, pins, target) = fixture();
    let slot = target.slot.clone();
    let retained = BTreeMap::from([(0, target)]);
    let sides = BTreeSet::from([(0, ProbeSide::Entry), (0, ProbeSide::Return)]);
    for (start, last, end) in [
        (None, Some(20), Some(30)),
        (Some(0), Some(20), Some(30)),
        (Some(10), Some(9), Some(30)),
        (Some(10), Some(20), None),
        (Some(10), Some(20), Some(0)),
        (Some(10), Some(20), Some(19)),
        (Some(10), Some(10), Some(10)),
    ] {
        let mut book = PairBook::default();
        let links = pair(&mut book);
        book.seal(
            &[AttachRound {
                slots: vec![0],
                started_ns: start,
                last_call_ns: last,
            }],
            Some(AttachBaseline { loss: 7, fault: 0 }),
            Some(0),
            &links,
            &sides,
            &retained,
            || end,
        );
        assert!(
            book.stamp_for(&slot, &pins, &links, &sides, &retained)
                .is_none()
        );
    }
    for samples in [
        vec![],
        vec![u64::MAX],
        vec![u64::MAX - 1, 2],
        vec![u64::MAX - 1, 1],
    ] {
        assert_eq!(
            checked_discovery_loss(samples),
            Err(PidContinuityRefusal::Loss)
        );
    }
    assert_eq!(checked_discovery_loss([3, 4]), Ok(7));
    let mut book = PairBook::default();
    assert!(
        book.prepare_baseline(Err(PidContinuityRefusal::Loss), Some(0))
            .is_none()
    );
    assert!(book.prepare_baseline(Ok(7), None).is_none());
    assert!(
        book.prepare_baseline(Ok(6), Some(0)).is_none(),
        "loss regression refuses"
    );
    let baseline = book.prepare_baseline(Ok(9), Some(2));
    assert_eq!(baseline, Some(AttachBaseline { loss: 9, fault: 2 }));
    let links = pair(&mut book);
    let round = [AttachRound {
        slots: vec![0],
        started_ns: Some(10),
        last_call_ns: Some(20),
    }];
    book.seal(&round, baseline, Some(3), &links, &sides, &retained, || {
        Some(30)
    });
    assert!(
        book.stamp_for(&slot, &pins, &links, &sides, &retained)
            .is_none()
    );
    let fresh = book.prepare_baseline(Ok(9), Some(3));
    book.seal(&round, fresh, Some(3), &links, &sides, &retained, || {
        Some(30)
    });
    assert!(
        book.stamp_for(&slot, &pins, &links, &sides, &retained)
            .is_some(),
        "historical nonzero loss/fault permits a fresh generation"
    );
    book.generation_serial = u64::MAX - 1;
    book.seal(&round, fresh, Some(3), &links, &sides, &retained, || {
        Some(30)
    });
    assert!(
        book.stamp_for(&slot, &pins, &links, &sides, &retained)
            .is_none()
    );
    let mut exhausted = PairBook {
        registration_serial: u64::MAX - 1,
        ..PairBook::default()
    };
    assert!(exhausted.register().is_none());
    assert!(exhausted.register().is_none());
    for observation in [true, false] {
        let tap = PidLifecycleTap::test_for(7, DiscoveryDomain::test_standin(901));
        {
            let mut state = tap.0.state.lock().unwrap();
            if observation {
                state.facts.observation_serial = u64::MAX - 1;
            } else {
                state.facts.fault_serial = u64::MAX - 1;
            }
        }
        if observation {
            tap.begin_read(Some(40));
            let mut record: DiscoveryRecord = unsafe { std::mem::zeroed() };
            record.kind = DISCOVERY_KIND_EXEC;
            record.case_id = DISCOVERY_EXEC_SAME_TASK_CANDIDATE;
            record.pid_tgid = (7u64 << 32) | 7;
            record.hook_ts_ns = 20;
            tap.observe_record(&record);
        } else {
            tap.observe_failure();
        }
        assert_eq!(tap.facts(), Err(PidContinuityRefusal::Serial));
        assert!(tap.begin_read(Some(50)).is_none());
        tap.observe_empty(Some(50), 0, 0);
        assert_eq!(
            tap.facts(),
            Err(PidContinuityRefusal::Serial),
            "exhausted serials never wrap or recover"
        );
    }
    let poisoned = PidLifecycleTap::test_for(7, DiscoveryDomain::test_standin(902));
    let tap = poisoned.clone();
    assert!(
        std::thread::spawn(move || {
            let _guard = tap.0.state.lock().unwrap();
            panic!("poison observer stand-in");
        })
        .join()
        .is_err()
    );
    assert_eq!(poisoned.facts(), Err(PidContinuityRefusal::Unavailable));
    assert!(poisoned.begin_read(Some(60)).is_none());
    let mut timing = RoundClock::default();
    timing.observe_call(Some(20));
    timing.observe_call(Some(19));
    assert!(timing.finish(vec![0]).started_ns.is_none());
}

#[test]
fn clock_origins_incomparable_reason_names_each_cause() {
    use super::TimeNsRead::{Absent, Present, Unreadable};
    use std::path::PathBuf;

    // Each incomparable shape names its cause, and the reason
    // agrees with the comparability verdict on every input, so
    // the two cannot drift apart.
    let same = PathBuf::from("time:[42]");
    let other = PathBuf::from("time:[43]");
    for (label, active, children, offsets, reason) in [
        (
            "comparable",
            Present(&same),
            Present(&same),
            Present("boottime 5 0\nmonotonic 0 0\n"),
            None,
        ),
        ("all absent", Absent, Absent, Absent, None),
        (
            "partially absent files",
            Absent,
            Present(&same),
            Present("monotonic 0 0\n"),
            Some("this kernel does not expose time-namespace files"),
        ),
        (
            "partially absent offsets",
            Present(&same),
            Present(&same),
            Absent,
            Some("this kernel does not expose time-namespace files"),
        ),
        (
            "unreadable active link",
            Unreadable,
            Present(&same),
            Present("monotonic 0 0\n"),
            Some("a process time-namespace link is unreadable"),
        ),
        (
            "unreadable children link",
            Present(&same),
            Unreadable,
            Present("monotonic 0 0\n"),
            Some("a process time-namespace link is unreadable"),
        ),
        (
            "unreadable offsets",
            Present(&same),
            Present(&same),
            Unreadable,
            Some("the monotonic timens offset is unreadable"),
        ),
        (
            "unreadable offsets beside an absent link",
            Absent,
            Present(&same),
            Unreadable,
            Some("the monotonic timens offset is unreadable"),
        ),
        (
            "namespaces differ",
            Present(&same),
            Present(&other),
            Present("monotonic 0 0\n"),
            Some("the process time namespace differs from its children's"),
        ),
        (
            "monotonic offset",
            Present(&same),
            Present(&same),
            Present("monotonic 0 1\n"),
            Some("the monotonic clock carries a time-namespace offset"),
        ),
        (
            "unparseable offset",
            Present(&same),
            Present(&same),
            Present("monotonic 0\n"),
            Some("the monotonic timens offset is unreadable"),
        ),
        (
            "non-canonical nanoseconds",
            Present(&same),
            Present(&same),
            Present("monotonic 0 1000000000\n"),
            Some("the monotonic timens offset is unreadable"),
        ),
        (
            "missing monotonic line",
            Present(&same),
            Present(&same),
            Present("boottime 0 0\n"),
            Some("the monotonic timens offset is unreadable"),
        ),
        (
            "duplicated monotonic line",
            Present(&same),
            Present(&same),
            Present("monotonic 0 0\nmonotonic 0 0\n"),
            Some("the monotonic timens offset is unreadable"),
        ),
    ] {
        let cause = super::clock_origins_incomparable_reason_with(active, children, offsets);
        assert_eq!(cause, reason, "{label} names its cause");
        assert_eq!(
            super::clock_origins_comparable_with(active, children, offsets),
            cause.is_none(),
            "{label}: the reason agrees with the verdict"
        );
    }
}

/// Absent-files twin: a kernel without time namespaces
/// (`CONFIG_TIME_NS=n`) exposes none of the three files, so every
/// clock shares the init origin and absent files compare (v0.7.1
/// bound these rows). Only an unreadable, mismatched or
/// unparseable file reads incomparable.
#[test]
fn clock_origins_all_absent_files_compare() {
    use super::TimeNsRead::Absent;

    assert!(
        super::clock_origins_comparable_with(Absent, Absent, Absent),
        "absent time-namespace files compare: no namespaces, one origin"
    );
    assert_eq!(
        super::clock_origins_incomparable_reason_with(Absent, Absent, Absent),
        None,
        "absent files name no incomparability cause"
    );
}

/// The live readers map exactly `ENOENT` to absent: a missing file
/// is a kernel without that file, while any other failure (a
/// directory read, a non-symlink readlink) is unreadable. Each
/// probe is deterministic for any user: no mounts, no privileges.
#[test]
fn time_ns_readers_map_only_not_found_to_absent() {
    use super::TimeNsRead::{Absent, Present, Unreadable};
    use super::{read_ns_link, read_ns_offsets};

    // Missing paths read absent.
    assert_eq!(
        read_ns_link("/proc/self/ns/definitely_not_a_namespace_file"),
        Absent
    );
    assert_eq!(
        read_ns_offsets("/proc/self/timens_offsets_definitely_missing"),
        Absent
    );
    // The live path itself never fails spuriously: present on a
    // time-namespace kernel, absent without one, never unreadable.
    assert!(matches!(
        read_ns_link("/proc/self/ns/time"),
        Present(_) | Absent
    ));
    // Wrong-typed paths fail closed as unreadable, never absent:
    // a readlink of a regular file (`EINVAL`), a file read of a
    // directory (`EISDIR`).
    assert_eq!(read_ns_link("/proc/self/cmdline"), Unreadable);
    assert_eq!(read_ns_offsets("/proc/self/ns"), Unreadable);
}
