//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/member_stop.rs

use super::*;
use crate::discovery::identity::kernel_key::KernelFile;
use scopekit_identity::file::keys::StatFileId;
use std::os::unix::fs::MetadataExt as _;
/// Backstop coverage classifies every service total: attached
/// holds prove coverage, every unattached end counts (each filed
/// its first-use row), and every other end is neutral. The table
/// sets each field alone so a misclassified field fails on its
/// own row.
/// The kernel word of one rendered device pair.
fn kdev(major: u64, minor: u64) -> u64 {
    scopekit_identity::KernelDev::of_pair(scopekit_procfs::maps::Device { major, minor }).word()
}

/// The device and inode that `maps` prints for the running test program.
fn own_program_row() -> (u64, u64) {
    use std::os::unix::ffi::OsStrExt as _;
    let program = std::env::current_exe().unwrap();
    let row = exec_rows(&std::fs::read("/proc/self/maps").unwrap())
        .into_iter()
        .find(|row| row.path == program.as_os_str().as_bytes())
        .expect("the test program is mapped");
    (row.maps_dev, row.maps_ino)
}

/// Whether the file is taken for the row's when the hook gives no answer.
fn by_numbers(file: std::fs::File, row: &ExecRow, through_map_files: bool) -> Result<(), String> {
    opened_row_file(file, row, through_map_files, &mut |_| None).map(|_| ())
}

/// A library that was only touched in a container: the hook read the number of
/// the copy, and maps and the opened file show the one of the file it was made
/// from. Only the key of the stop will do, not that of a file that another
/// thread mapped there since.
#[test]
fn a_touched_copy_is_the_stopped_file_when_the_hook_reads_the_same_key() {
    let open = || std::fs::File::open("/proc/self/exe").unwrap();
    let (maps_dev, maps_ino) = own_program_row();
    let key = |dev, ino| MemberFileKey { dev, ino };
    let stopped = key(maps_dev + 1, maps_ino + 7);
    let row = ExecRow {
        start: 0x1000,
        end: 0x2000,
        key: stopped,
        maps_ino,
        maps_dev,
        stopping: true,
        path: b"/x".to_vec(),
    };
    for through_map_files in [true, false] {
        for (answer, taken) in [
            (Some(stopped), true),
            (Some(key(stopped.dev, stopped.ino + 1)), false),
            (Some(key(stopped.dev + 1, stopped.ino)), false),
            (Some(key(maps_dev, maps_ino)), false),
            (None, false),
        ] {
            let mut asked = 0;
            let opened = opened_row_file(open(), &row, through_map_files, &mut |file| {
                assert_eq!(file.metadata().unwrap().ino(), maps_ino);
                asked += 1;
                answer.map(on_disk)
            });
            assert_eq!(opened.is_ok(), taken, "{answer:?}");
            assert_eq!(asked, 1);
        }
    }
    // Only the stopped mapping has a key to compare with.
    let neighbor = ExecRow {
        stopping: false,
        maps_ino: maps_ino + 7,
        ..row
    };
    let opened = opened_row_file(open(), &neighbor, true, &mut |_| panic!("asked"));
    assert!(opened.is_err());
}

/// The program is stopped while the kernel is asked, so there is no question
/// after its time.
#[test]
fn the_hook_is_not_asked_after_the_time_of_the_stopped_program() {
    let key = MemberFileKey { dev: 1, ino: 2 };
    let asked = std::rc::Rc::new(std::cell::Cell::new(0));
    let count = asked.clone();
    let _kernel = crate::discovery::identity::kernel_key::let_kernel_name_files(move |_| {
        count.set(count.get() + 1);
        Some(on_disk(key))
    });
    let file = std::fs::File::open("/proc/self/exe").unwrap();
    let now = crate::clock::now();
    assert_eq!(kernel_file_within(&file, now), None);
    assert_eq!(asked.get(), 0);
    let later = now + std::time::Duration::from_secs(60);
    assert_eq!(kernel_file_within(&file, later), Some(on_disk(key)));
    assert_eq!(asked.get(), 1);
}

/// Opened by path, the file can be one of another file system that has the
/// same inode number. `map_files` opens the mapping's own file.
#[test]
fn a_path_opened_file_of_another_device_is_refused() {
    let open = || std::fs::File::open("/proc/self/exe").unwrap();
    let (dev, ino) = own_program_row();
    let row = |maps_dev| ExecRow {
        start: 0x1000,
        end: 0x2000,
        key: MemberFileKey { dev: maps_dev, ino },
        maps_ino: ino,
        maps_dev,
        stopping: false,
        path: b"/x".to_vec(),
    };
    assert!(by_numbers(open(), &row(dev), false).is_ok());
    assert!(by_numbers(open(), &row(dev + 1), false).is_err());
    assert!(by_numbers(open(), &row(dev + 1), true).is_ok());
}

#[test]
fn member_stop_coverage_classifies_every_end() {
    // Attached holds prove coverage.
    let stats = MemberStopStats {
        attached_resumes: 3,
        ..MemberStopStats::default()
    };
    assert_eq!(member_stop_coverage(&stats), (3, 0));
    // Every unattached end counts: refused, timed-out, forced,
    // unproven, FUSE-backed, moved-out, watchdog-lost, unreadable.
    for field in [
        "refused_resumes",
        "timed_out",
        "forced_resumes",
        "unproven_resumes",
        "fuse_resumes",
        "moved_out_resumes",
        "lost_guard_resumes",
        "unreadable",
    ] {
        let mut stats = MemberStopStats::default();
        match field {
            "refused_resumes" => stats.refused_resumes = 2,
            "timed_out" => stats.timed_out = 2,
            "forced_resumes" => stats.forced_resumes = 2,
            "unproven_resumes" => stats.unproven_resumes = 2,
            "fuse_resumes" => stats.fuse_resumes = 2,
            "moved_out_resumes" => stats.moved_out_resumes = 2,
            "lost_guard_resumes" => stats.lost_guard_resumes = 2,
            "unreadable" => stats.unreadable = 2,
            _ => unreachable!("table field {field}"),
        }
        assert_eq!(
            member_stop_coverage(&stats),
            (0, 2),
            "{field} must count unattached"
        );
    }
    // Mixed ends sum on their own sides.
    let stats = MemberStopStats {
        attached_resumes: 4,
        refused_resumes: 1,
        timed_out: 2,
        unreadable: 3,
        ..MemberStopStats::default()
    };
    assert_eq!(member_stop_coverage(&stats), (4, 6));
    // Neutral ends never move either side: stops, clears,
    // departures, retries, non-members, overflows, read waits.
    for field in [
        "stopped",
        "provider_holds",
        "cleared_files",
        "departed",
        "resume_unavailable",
        "not_members",
        "stop_staged_overflow",
        "refused_overflow",
        "unsettled_reads",
    ] {
        let mut stats = MemberStopStats {
            attached_resumes: 1,
            ..MemberStopStats::default()
        };
        match field {
            "stopped" => stats.stopped = 5,
            "provider_holds" => stats.provider_holds = 5,
            "cleared_files" => stats.cleared_files = 5,
            "departed" => stats.departed = 5,
            "resume_unavailable" => stats.resume_unavailable = 5,
            "not_members" => stats.not_members = 5,
            "stop_staged_overflow" => stats.stop_staged_overflow = 5,
            "refused_overflow" => stats.refused_overflow = 5,
            "unsettled_reads" => stats.unsettled_reads = 5,
            _ => unreachable!("table field {field}"),
        }
        assert_eq!(
            member_stop_coverage(&stats),
            (1, 0),
            "{field} must stay neutral"
        );
    }
    // Nothing running: zero coverage, never unknown.
    assert_eq!(member_stop_coverage(&MemberStopStats::default()), (0, 0));
}

/// Staged-key recording keeps every staging under the staged cap,
/// held or not (the intake and the drain race to queue first, so the
/// recorder cannot condition on the stop mark): past the cap a key
/// goes unrecorded and counted, and its hold keeps the bound backstop.
/// Re-recording a retained identity overwrites in place.
#[test]
fn staged_keys_record_every_staging_under_the_cap() {
    let key = ObjectKey {
        device: scopekit_procfs::maps::Device { major: 0, minor: 1 },
        inode: 7,
    };
    let mut state = MemberStopState::default();
    // Every staging records, stop-queued or not.
    state.note_staged_key(StatFileId::from_word(0, 1, None).into(), key);
    assert_eq!(
        state
            .staged_keys
            .get(&StatFileId::from_word(0, 1, None).into()),
        Some(&key)
    );
    let key2 = ObjectKey {
        device: scopekit_procfs::maps::Device { major: 0, minor: 2 },
        inode: 8,
    };
    state.note_staged_key(StatFileId::from_word(0, 1, None).into(), key2);
    assert_eq!(state.staged_keys.len(), 1);
    assert_eq!(
        state
            .staged_keys
            .get(&StatFileId::from_word(0, 1, None).into()),
        Some(&key2)
    );
    // Past the cap a key goes unrecorded and counted.
    for index in 2..=(MEMBER_STOP_STAGED_CAP as u64 + 1) {
        state.note_staged_key(StatFileId::from_word(0, index, None).into(), key);
    }
    assert_eq!(state.staged_keys.len(), MEMBER_STOP_STAGED_CAP);
    assert_eq!(state.stats.stop_staged_overflow, 1);
    assert!(
        !state.staged_keys.contains_key(
            &StatFileId::from_word(0, MEMBER_STOP_STAGED_CAP as u64 + 1, None).into()
        ),
        "the excess identity goes unrecorded"
    );
}

/// Re-recording a retained identity in a full map overwrites in
/// place without overflow: the retain-disjunct, not the cap,
/// governs identities already recorded (adapted: the reverse
/// index is gone, so the move clause asserts the forward map).
#[test]
fn staged_keys_rerecord_in_a_full_map_without_overflow() {
    let mut state = MemberStopState::default();
    for index in 0..(MEMBER_STOP_STAGED_CAP as u64) {
        let key = ObjectKey {
            device: scopekit_procfs::maps::Device { major: 0, minor: 1 },
            inode: 100 + index,
        };
        state.note_staged_key(StatFileId::from_word(0, index, None).into(), key);
    }
    assert_eq!(state.staged_keys.len(), MEMBER_STOP_STAGED_CAP);
    let moved = ObjectKey {
        device: scopekit_procfs::maps::Device { major: 0, minor: 2 },
        inode: 999_999,
    };
    state.note_staged_key(StatFileId::from_word(0, 0, None).into(), moved);
    assert_eq!(
        state
            .staged_keys
            .get(&StatFileId::from_word(0, 0, None).into()),
        Some(&moved),
        "the forward map takes the new key"
    );
    assert_eq!(state.staged_keys.len(), MEMBER_STOP_STAGED_CAP);
    assert_eq!(
        state.stats.stop_staged_overflow, 0,
        "re-recording a retained identity never overflows"
    );
}

/// The stamp of one refused file.
fn refused_file(number: u64) -> scopekit_identity::Stamp {
    scopekit_identity::Stamp::joined(
        0,
        scopekit_identity::file::change::Pin::from_parts(number, 0, (0, 0)),
        None,
    )
}

/// A refused staging past the refused cap stays unretained and
/// counted: its hold keeps the bound backstop (counted there as
/// timed-out), and the dropped refusal is visible instead of
/// silent. Re-recording an already-retained identity never counts.
#[test]
fn refused_overflow_counts_past_cap_identities() {
    let mut state = MemberStopState::default();
    for index in 0..(MEMBER_STOP_REFUSED_CAP as u64) {
        state.note_refused(refused_file(index));
    }
    assert_eq!(state.refused.len(), MEMBER_STOP_REFUSED_CAP);
    state.note_refused(refused_file(MEMBER_STOP_REFUSED_CAP as u64));
    assert_eq!(state.stats.refused_overflow, 1, "the excess refusal counts");
    assert!(
        !state.refused.contains(&as_refused(
            &refused_file(MEMBER_STOP_REFUSED_CAP as u64).into()
        )),
        "the excess refusal stays unretained"
    );
    state.note_refused(refused_file(0));
    assert_eq!(
        state.stats.refused_overflow, 1,
        "re-recording a retained identity never counts"
    );
}

#[test]
fn fuse_devices_come_from_mountinfo() {
    let mountinfo = b"22 1 8:2 / / rw,relatime shared:1 - ext4 /dev/sda2 rw\n\
40 22 0:45 / /mnt/sq ro,nosuid shared:20 - fuse.squashfuse squashfuse ro,user_id=1000\n\
41 22 0:46 / /mnt/plain rw shared:21 - fuse /dev/fuse rw\n\
42 22 7:3 / /mnt/blk rw shared:22 - fuseblk /dev/loop3 rw\n\
43 22 0:47 / /mnt/fusectl rw shared:23 - fusectl fusectl rw\n";
    let devices = fuse_devices(mountinfo);
    assert_eq!(
        devices,
        BTreeSet::from([kdev(0, 45), kdev(0, 46), kdev(7, 3)]),
        "fuse, fuse.* and fuseblk only"
    );
}

/// The kernel prints a FUSE block mount with its subtype too
/// (`fuseblk.<subtype>`).
#[test]
fn fuseblk_subtypes_are_fuse_backed() {
    let mountinfo = b"44 22 7:4 / /mnt/exfat rw shared:24 - fuseblk.exfat /dev/loop4 rw\n\
45 22 7:5 / /mnt/fuseblkish rw shared:25 - fuseblkx /dev/loop5 rw\n";
    assert_eq!(
        fuse_devices(mountinfo),
        BTreeSet::from([kdev(7, 4)]),
        "fuseblk.* only"
    );
}

/// `mountinfo` escapes only space, tab, newline and backslash: a
/// mount point that is not UTF-8 is printed raw, and its FUSE mount
/// must still be found.
#[test]
fn fuse_devices_parse_non_utf8_mount_paths() {
    let mut mountinfo = b"46 22 0:48 / /mnt/".to_vec();
    mountinfo.extend_from_slice(&[0xff, 0xfe]);
    mountinfo.extend_from_slice(b" rw shared:26 - fuse.sshfs host:/ rw\n");
    assert_eq!(fuse_devices(&mountinfo), BTreeSet::from([kdev(0, 48)]));
}

#[test]
fn overlay_devices_come_from_mountinfo() {
    let mountinfo = b"22 1 8:2 / / rw,relatime shared:1 - ext4 /dev/sda2 rw\n\
50 22 0:51 / /merged rw shared:30 - overlay overlay rw,lowerdir=/l,upperdir=/u,workdir=/w\n\
51 22 0:52 / /mnt/fo rw shared:31 - fuse.fuse-overlayfs fuse-overlayfs rw\n";
    assert_eq!(overlay_devices(mountinfo), BTreeSet::from([kdev(0, 51)]));
}

/// A row at the stopping range on another device stands for the
/// stopped file only when that device is an overlay mount (whose
/// maps name the overlay inode while the hook keys the backing
/// file); any other device there is a replaced mapping.
#[test]
fn a_stopping_row_on_another_device_needs_an_overlay_mount() {
    let row = ExecRow {
        start: 0x3000,
        end: 0x4000,
        key: MemberFileKey { dev: 43, ino: 7 },
        maps_ino: 7,
        maps_dev: 43,
        stopping: false,
        path: b"/usr/lib/libx.so".to_vec(),
    };
    let stop = MemberStop {
        file: MemberFileKey { dev: 23, ino: 7 },
        hook_ts_ns: 1,
        vm_start: 0x3000,
        vm_end: 0x4000,
    };
    let rows = with_stopping_row(vec![row.clone()], &stop, &BTreeSet::new());
    assert!(!rows.iter().any(|row| row.stopping), "not an overlay");
    let rows = with_stopping_row(vec![row], &stop, &BTreeSet::from([43]));
    assert!(rows[0].stopping, "an overlay mount");
}

/// Opened by path (no `map_files`), the stopping row proves the
/// stopped file only when its maps inode is the kernel row's inode:
/// the path names what maps printed, not the VMA's own file.
#[test]
fn a_path_opened_stopping_row_needs_the_stopped_inode() {
    let open = || std::fs::File::open("/proc/self/exe").unwrap();
    let (dev, ino) = own_program_row();
    let row = ExecRow {
        start: 0x1000,
        end: 0x2000,
        key: MemberFileKey {
            dev: 1,
            ino: ino + 1,
        },
        maps_ino: ino,
        maps_dev: dev,
        stopping: true,
        path: b"/x".to_vec(),
    };
    assert!(by_numbers(open(), &row, false).is_err());
    let same = ExecRow {
        key: MemberFileKey { dev: 1, ino },
        ..row
    };
    assert!(by_numbers(open(), &same, false).is_ok());
}

/// The stopping row is the kernel's exact mapping: another range at
/// the same start, or (same device domain) another inode there, is a
/// replaced mapping and proves nothing about the stopped file.
#[test]
fn the_stopping_row_needs_the_exact_mapping_and_inode() {
    let row = |dev, ino, start, end| ExecRow {
        start,
        end,
        key: MemberFileKey { dev, ino },
        maps_ino: ino,
        maps_dev: dev,
        stopping: false,
        path: b"/usr/lib/libx.so".to_vec(),
    };
    let stop = |dev, ino, vm_start, vm_end| MemberStop {
        file: MemberFileKey { dev, ino },
        hook_ts_ns: 1,
        vm_start,
        vm_end,
    };
    let rows = with_stopping_row(
        vec![row(1, 7, 0x3000, 0x4000)],
        &stop(1, 7, 0x3000, 0x5000),
        &BTreeSet::new(),
    );
    assert!(!rows.iter().any(|row| row.stopping), "another range end");
    let rows = with_stopping_row(
        vec![row(1, 9, 0x3000, 0x4000)],
        &stop(1, 7, 0x3000, 0x4000),
        &BTreeSet::new(),
    );
    assert!(
        !rows.iter().any(|row| row.stopping),
        "another inode, same domain"
    );
    let rows = with_stopping_row(
        vec![row(1, 7, 0x3000, 0x4000)],
        &stop(1, 7, 0x3000, 0x4000),
        &BTreeSet::new(),
    );
    assert!(rows[0].stopping, "the exact mapping");
}

/// Through `map_files` the stopping row's file must be the kernel
/// row's inode itself.
#[test]
fn a_stopping_row_opened_through_map_files_must_be_the_stopped_inode() {
    use std::os::unix::fs::MetadataExt as _;
    let open = || std::fs::File::open("/proc/self/exe").unwrap();
    let ino = open().metadata().unwrap().ino();
    let row = ExecRow {
        start: 0x1000,
        end: 0x2000,
        key: MemberFileKey {
            dev: 1,
            ino: ino + 1,
        },
        maps_ino: ino,
        maps_dev: 2,
        stopping: true,
        path: b"/x".to_vec(),
    };
    assert!(by_numbers(open(), &row, true).is_err());
    let exact = ExecRow {
        key: MemberFileKey { dev: 1, ino },
        ..row
    };
    assert!(by_numbers(open(), &exact, true).is_ok());
}

#[test]
fn stop_staged_identities_are_bounded_and_the_overflow_counts() {
    let mut state = MemberStopState::default();
    for ino in 0..MEMBER_STOP_STAGED_CAP as u64 + 3 {
        state.note_stop_staged(StatFileId::from_word(7, ino, None).into());
    }
    assert_eq!(state.stop_staged.len(), MEMBER_STOP_STAGED_CAP);
    assert_eq!(state.stats.stop_staged_overflow, 3);
    // A retained identity stays retained.
    state.note_stop_staged(StatFileId::from_word(7, 0, None).into());
    assert_eq!(state.stats.stop_staged_overflow, 3);
}

#[test]
fn the_stopping_row_is_proven_under_its_kernel_key() {
    let row = |dev, ino, start| ExecRow {
        start,
        end: start + 0x1000,
        key: MemberFileKey { dev, ino },
        maps_ino: ino,
        maps_dev: dev,
        stopping: false,
        path: b"/usr/lib/libx.so".to_vec(),
    };
    let stop = |dev, ino, vm_start| MemberStop {
        file: MemberFileKey { dev, ino },
        hook_ts_ns: 1,
        vm_start,
        vm_end: vm_start + 0x1000,
    };
    // Same domain: the exact row moves first, nothing is added.
    let rows = with_stopping_row(
        vec![row(1, 5, 0x1000), row(1, 7, 0x3000)],
        &stop(1, 7, 0x3000),
        &BTreeSet::new(),
    );
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].key, MemberFileKey { dev: 1, ino: 7 });
    // Overlay, other device: the row at the stopping range is proven
    // under the kernel key too.
    let rows = with_stopping_row(
        vec![row(43, 5, 0x1000), row(43, 7, 0x3000)],
        &stop(23, 7, 0x3000),
        &BTreeSet::from([43]),
    );
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[0].key, MemberFileKey { dev: 23, ino: 7 });
    assert_eq!(rows[0].start, 0x3000, "it reads the same mapping");
    // Overlay, other device and inode number: found by range alone.
    let rows = with_stopping_row(
        vec![row(43, 5, 0x1000), row(43, 7, 0x3000)],
        &stop(23, 991, 0x3000),
        &BTreeSet::from([43]),
    );
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[0].key, MemberFileKey { dev: 23, ino: 991 });
    assert_eq!(rows[0].start, 0x3000);
    assert_eq!(rows[0].maps_ino, 7, "an open still matches what maps names");
    // A same-inode row elsewhere is not the stopping mapping.
    let rows = with_stopping_row(
        vec![row(43, 7, 0x1000)],
        &stop(23, 7, 0x8000),
        &BTreeSet::from([43]),
    );
    assert_eq!(rows.len(), 1, "unmapped since: nothing to prove");
    assert_eq!(rows[0].key, MemberFileKey { dev: 43, ino: 7 });
}

/// A range remapped after the maps snapshot (or a path naming a newer
/// file) opens another inode: refused, so nothing is proven, staged
/// or cleared under the row's key.
#[test]
fn an_opened_file_must_be_the_mapped_inode() {
    let open = || std::fs::File::open("/proc/self/exe").unwrap();
    let (dev, ino) = own_program_row();
    let row = |maps_ino, key_ino| ExecRow {
        start: 0x1000,
        end: 0x2000,
        key: MemberFileKey {
            dev: 1,
            ino: key_ino,
        },
        maps_ino,
        maps_dev: dev,
        stopping: false,
        path: b"/x".to_vec(),
    };
    assert!(by_numbers(open(), &row(ino, ino), true).is_ok());
    assert!(by_numbers(open(), &row(ino, ino), false).is_ok());
    assert!(by_numbers(open(), &row(ino + 1, ino + 1), true).is_err());
    assert!(by_numbers(open(), &row(ino + 1, ino + 1), false).is_err());
    // The kernel key's inode is the backing file's: map_files only.
    assert!(by_numbers(open(), &row(ino + 1, ino), true).is_ok());
    assert!(by_numbers(open(), &row(ino + 1, ino), false).is_err());
}

#[test]
fn exec_rows_keep_only_executable_file_rows_with_kernel_dev() {
    let maps = b"5555-6666 r-xp 00001000 fd:01 1234   /usr/lib/libx.so\n\
7000-8000 r--p 00000000 fd:01 1234   /usr/lib/libx.so\n\
9000-a000 r-xp 00000000 00:00 0      [vdso]\n\
b000-c000 r-xp 00000000 00:2f 0      /memfd:jit (deleted)\n\
d000-e000 r-xp 00000000 103:05 77  /opt/with space.so\n";
    let rows = exec_rows(maps);
    assert_eq!(rows.len(), 2, "{rows:?}");
    assert_eq!(
        rows[0].key,
        MemberFileKey {
            dev: (0xfd << 20) | 1,
            ino: 1234
        }
    );
    assert_eq!((rows[0].start, rows[0].end), (0x5555, 0x6666));
    assert_eq!(rows[0].path, b"/usr/lib/libx.so");
    assert_eq!(
        rows[1].key,
        MemberFileKey {
            dev: (0x103 << 20) | 5,
            ino: 77
        }
    );
    assert_eq!(rows[1].path, b"/opt/with space.so");
}

/// The inode numbers and names of the rows that `exec_rows` keeps.
fn kept(maps: &[u8]) -> Vec<(u64, Vec<u8>)> {
    let rows = exec_rows(maps).into_iter();
    rows.map(|row| (row.maps_ino, row.path)).collect()
}

#[test]
fn exec_rows_leave_out_a_row_that_is_not_executable() {
    let maps = b"1000-2000 r--p 00000000 fd:01 5 /a\n\
2000-3000 rw-s 00000000 fd:01 6 /b\n\
3000-4000 --xp 00000000 fd:01 7 /c\n";
    assert_eq!(kept(maps), [(7, b"/c".to_vec())]);
}

#[test]
fn exec_rows_leave_out_a_row_without_a_file() {
    let maps = b"1000-2000 r-xp 00000000 00:00 0 /dev/zero-like\n\
2000-3000 r-xp 00000000 00:00 0 \n\
3000-4000 r-xp 00000000 fd:01 8\n\
4000-5000 r-xp 00000000 fd:01 9 [vdso]\n";
    assert_eq!(kept(maps), []);
}

#[test]
fn exec_rows_keep_a_name_that_is_not_utf8() {
    let maps = b"1000-2000 r-xp 00000000 fd:01 5    /lib/\xff\xfe.so\n";
    assert_eq!(kept(maps), [(5, b"/lib/\xff\xfe.so".to_vec())]);
}

#[test]
fn exec_rows_keep_the_mark_of_a_deleted_name() {
    let maps = b"1000-2000 r-xp 00000000 fd:01 5    /lib/gone.so (deleted)\n";
    assert_eq!(kept(maps), [(5, b"/lib/gone.so (deleted)".to_vec())]);
}

#[test]
fn exec_rows_skip_a_broken_line_and_keep_the_others() {
    let maps = b"1000-2000 r-xp 00000000 fd:01 5 /a\n\
not a maps line\n\
2000-3000 r-xp\n\
zz-3000 r-xp 00000000 fd:01 6 /bad-address\n\
3000-4000 r-xp 00000000 fd 6 /bad-device\n\
3000-4000 r-xp 00000000 fd:01 x /bad-inode\n\
\xff\n\
\n\
4000-5000 r-xp 00000000 fd:01 7 /b\n";
    assert_eq!(kept(maps), [(5, b"/a".to_vec()), (7, b"/b".to_vec())]);
}

fn on_disk(key: MemberFileKey) -> KernelFile {
    KernelFile::new(key, 0xef53)
}

thread_local! {
    static LAYER_BELOW: std::cell::RefCell<Option<std::path::PathBuf>> =
        const { std::cell::RefCell::new(None) };
}

/// The file that this test has in the layer below an overlay.
pub(super) fn layer_below() -> Option<std::path::PathBuf> {
    LAYER_BELOW.with_borrow(Clone::clone)
}

pub(crate) fn let_the_layer_below_have(file: Option<std::path::PathBuf>) {
    LAYER_BELOW.set(file);
}

/// The stamp of one refused file under `number`, born at `born_secs`.
fn refused_at(number: u64, born_secs: u64) -> scopekit_identity::Stamp {
    scopekit_identity::Stamp::joined(
        7,
        scopekit_identity::file::change::Pin::from_parts(number, 1024, (100, 5)),
        Some(std::time::UNIX_EPOCH + std::time::Duration::from_secs(born_secs)),
    )
}

/// R82: a refusal is for one birth of its numbers, so a new file
/// under a refused number stops and stages instead of staying refused.
#[test]
fn a_new_file_under_a_refused_number_is_not_refused() {
    let mut state = MemberStopState::default();
    state.note_refused(refused_at(9, 100));
    assert!(
        !state
            .refused
            .contains(&as_refused(&refused_at(9, 200).into())),
        "a new birth under a refused number is not refused"
    );
    assert!(
        state
            .refused
            .contains(&as_refused(&refused_at(9, 100).into())),
        "the refused birth stays refused"
    );
}

/// R82: a staged key is for one birth of its numbers, so a new file
/// under a staged number reads no staged key.
#[test]
fn a_new_file_under_a_staged_number_reads_no_staged_key() {
    let key = ObjectKey {
        device: scopekit_procfs::maps::Device { major: 0, minor: 1 },
        inode: 7,
    };
    let id = |born_secs| {
        StatFileId::from_word(
            7,
            9,
            Some(std::time::UNIX_EPOCH + std::time::Duration::from_secs(born_secs)),
        )
        .into()
    };
    let mut state = MemberStopState::default();
    state.note_staged_key(id(100), key);
    assert_eq!(
        state.staged_keys.get(&id(200)),
        None,
        "a new birth under a staged number reads no staged key"
    );
    assert_eq!(
        state.staged_keys.get(&id(100)),
        Some(&key),
        "the staged birth still reads its key"
    );
}

/// R82: stop staging is for one birth of its numbers, so a new file
/// under a stop-staged number owes its own first-use row.
#[test]
fn a_new_file_under_a_stop_staged_number_owes_its_row() {
    let id = |born_secs| {
        StatFileId::from_word(
            7,
            9,
            Some(std::time::UNIX_EPOCH + std::time::Duration::from_secs(born_secs)),
        )
        .into()
    };
    let mut state = MemberStopState::default();
    state.note_stop_staged(id(100));
    assert!(
        !state.staged_by_stop(&id(200)),
        "a new birth under a stop-staged number owes its own row"
    );
    assert!(
        state.staged_by_stop(&id(100)),
        "the staged birth stays staged"
    );
}
