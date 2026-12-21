//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
use super::mapping::parse_probed_maps_line;
use super::*;
use crate::maps::Device;
use std::cell::Cell;

/// `open_object_errno` preserves the open errno without changing the
/// reason `open_object` reports for the same failure: a missing path
/// carries its `ENOENT`, a directory carries no errno (a type
/// refusal, never exhaustion), and a real object opens.
#[test]
fn open_object_errno_preserves_errno_with_identical_reasons() {
    let missing = Path::new("/private/definitely-missing-p11scope-lib.so");
    let plain = open_object(missing).unwrap_err();
    let typed = open_object_errno(missing).unwrap_err();
    assert_eq!(typed.reason, plain);
    assert!(typed.reason.contains("open failed"), "{}", typed.reason);
    assert_eq!(typed.errno, Some(libc::ENOENT));
    let directory = open_object_errno(&std::env::temp_dir()).unwrap_err();
    assert_eq!(directory.reason, "not a regular file");
    assert_eq!(directory.errno, None);
    assert!(open_object_errno(Path::new("/bin/sh")).is_ok());
}

/// `open_regular_errno` preserves the open errno without changing the
/// reason `open_regular` reports for the same failure: a missing path
/// carries its `ENOENT`, a directory carries no errno (a type
/// refusal, never exhaustion), and a real object opens. The swap
/// retired this forward's last in-tree callers, so the test pins the
/// public entry directly.
#[test]
fn open_regular_errno_preserves_errno_with_identical_reasons() {
    let missing = Path::new("/private/definitely-missing-p11scope-lib.so");
    let plain = open_regular(missing).unwrap_err();
    let typed = open_regular_errno(missing).unwrap_err();
    assert_eq!(typed.reason, plain);
    assert!(typed.reason.contains("open failed"), "{}", typed.reason);
    assert_eq!(typed.errno, Some(libc::ENOENT));
    let directory = open_regular_errno(&std::env::temp_dir()).unwrap_err();
    assert_eq!(directory.reason, "not a regular file");
    assert_eq!(directory.errno, None);
    assert!(open_regular_errno(Path::new("/bin/sh")).is_ok());
}

#[test]
fn retained_process_view_mount_table_controls_the_mapping_device() {
    let file = open_object(Path::new("/bin/sh")).unwrap();
    let observer = mapping_file_key(&file).unwrap();
    let target_major = observer.device_major.saturating_add(1);
    let target_minor = observer.device_minor.saturating_add(1);
    let target_mountinfo = format!(
        "{} 1 {target_major}:{target_minor} / /target rw - ext4 /dev/target rw\n",
        observer.mount_id
    );

    let found = mapping_file_key_in_mountinfo(&file, &target_mountinfo).unwrap();
    assert_eq!(found.mount_id, observer.mount_id);
    assert_eq!(
        (found.device_major, found.device_minor),
        (target_major, target_minor),
        "an fd opened through a retained process view must resolve in that view's mount table"
    );
    assert_eq!(found.inode, observer.inode, "inode still comes from fstat");
    let error =
        mapping_file_key_in_mountinfo(&file, "999999 1 8:1 / /other rw - ext4 /dev/other rw\n")
            .expect_err("an absent view-local mount ID must remain incomparable");
    assert!(error.contains("is missing from the mount table"), "{error}");
}

/// The identity pin parses from bounded reads, never a mapping:
/// files the instance hooks already watch must never be mapped by
/// the observer (the mapping bumps the file's epoch and fails
/// in-flight joins in every target process), and a truncation
/// landing mid-parse would raise SIGBUS instead of a catchable
/// error. Pins the `inspect_file_with_reader_exporting` body, like
/// the scan's call-site pins: the overlay self-mapping probe
/// elsewhere in this file keeps its own one-page mapping.
#[test]
fn identity_pin_parses_from_reads_never_a_mapping() {
    let body = include_str!("../identity.rs")
        .split_once("fn inspect_file_with_reader_exporting(")
        .expect("the pin entry keeps its name")
        .1
        .split_once("\n}\n")
        .expect("top-level fns close at column 0")
        .0;
    for token in ["memmap2", "Mmap", "Mmap::map"] {
        assert!(
            !body.contains(token),
            "the pin must not map: found {token:?}"
        );
    }
}

#[test]
fn the_missing_mount_classifier_matches_only_the_missing_mount_error() {
    let file = open_object(Path::new("/bin/sh")).unwrap();
    let missing =
        mapping_file_key_in_mountinfo(&file, "999999 1 8:1 / /other rw - ext4 /dev/other rw\n")
            .expect_err("fixture table lacks the fd's mount");
    assert!(is_missing_mount_id_error(&missing));
    assert!(is_missing_mount_id_error(&format!(
        "mapping identity unavailable: {missing}"
    )));
    for other in [
        "metadata failed: stale",
        "reading fd mount identity failed: stale",
        "fd mount identity is missing",
        "invalid fd mount identity \"x\"",
        "invalid mount device \"8\"",
    ] {
        assert!(!is_missing_mount_id_error(other), "{other}");
    }
}

#[test]
fn eof_probe_reads_one_byte_outside_any_allowance() {
    let path = std::env::temp_dir().join(format!("p11scope-eof-probe-{}", std::process::id()));
    std::fs::write(&path, b"abc").unwrap();
    let file = open_object(&path).unwrap();
    assert!(!eof_at(&file, 0).unwrap());
    assert!(!eof_at(&file, 2).unwrap());
    assert!(eof_at(&file, 3).unwrap());
    assert!(eof_at(&file, 99).unwrap());
    std::fs::remove_file(&path).unwrap();
}

#[test]
fn an_early_zero_read_ends_the_read_as_an_empty_file() {
    // No length comes from stat: a zero read is end-of-file by
    // contract, so the read ends there (one call, no retry) with
    // the empty bytes the reader reported.
    let file = open_object(Path::new("/bin/sh")).unwrap();
    let calls = Cell::new(0);
    let result = read_object_bytes_with(&file, |_, bytes, _| {
        let call = calls.get();
        calls.set(call + 1);
        if call == 0 { Ok(0) } else { Ok(bytes.len()) }
    });

    assert_eq!(calls.get(), 1, "end-of-file stops before a retry");
    match result {
        Ok(bytes) => assert!(
            bytes.is_empty(),
            "a first zero read reports an empty file, got {} bytes",
            bytes.len()
        ),
        Err(error) => panic!("a first zero read ends the read: {error}"),
    }
}

/// A scripted self-mapping probe: `overlay`/`btrfs` answer the
/// filesystem questions and `key` answers the kernel-rendered maps key,
/// counting consultations. Real overlayfs/btrfs splits are unmountable
/// without privileges, so unit tests script the kernel side.
struct FakeSelfMappingProbe {
    overlay: bool,
    btrfs: bool,
    key: Option<ObjectKey>,
    overlay_checks: Cell<usize>,
    btrfs_checks: Cell<usize>,
    probes: Cell<usize>,
}

impl FakeSelfMappingProbe {
    fn new(overlay: bool, key: Option<ObjectKey>) -> Self {
        Self {
            overlay,
            btrfs: false,
            key,
            overlay_checks: Cell::new(0),
            btrfs_checks: Cell::new(0),
            probes: Cell::new(0),
        }
    }

    fn new_btrfs(key: Option<ObjectKey>) -> Self {
        Self {
            overlay: false,
            btrfs: true,
            key,
            overlay_checks: Cell::new(0),
            btrfs_checks: Cell::new(0),
            probes: Cell::new(0),
        }
    }
}

impl SelfMappingProbe for FakeSelfMappingProbe {
    fn fd_is_on_overlayfs(&self, _file: &std::fs::File) -> bool {
        self.overlay_checks.set(self.overlay_checks.get() + 1);
        self.overlay
    }

    fn fd_is_on_btrfs(&self, _file: &std::fs::File) -> bool {
        self.btrfs_checks.set(self.btrfs_checks.get() + 1);
        self.btrfs
    }

    fn kernel_maps_key(
        &self,
        _file: &std::fs::File,
        _budget: &mut dyn ProbeBudget,
    ) -> Option<ObjectKey> {
        self.probes.set(self.probes.get() + 1);
        self.key
    }
}

/// The inode a two-container docker run really produced for one shared
/// image-layer object.
const INODE: u64 = 56_317_450;

fn overlay(minor: u64) -> ObjectKey {
    ObjectKey {
        device: Device { major: 0, minor },
        inode: INODE,
    }
}

/// The backing identity a pre-6.8 kernel prints for an overlay mapping:
/// `00:15` is 0:21, the measured 6.1 rendering of the `overlay(41)` fd.
fn backing_key() -> ObjectKey {
    ObjectKey {
        device: Device {
            major: 0,
            minor: 21,
        },
        inode: INODE,
    }
}

/// A real file on a real filesystem for probe fixtures. Uses the process
/// temp dir so the repo's `TMPDIR` lane override applies.
fn probe_tempfile(name: &str) -> (std::path::PathBuf, std::fs::File) {
    let dir = std::env::temp_dir().join(format!(
        "p11scope-manifest-probe-{}-{name}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("probed.so");
    std::fs::write(&path, "p11scope-self-mapping-probe:page-one").unwrap();
    let file = std::fs::File::open(&path).unwrap();
    (dir, file)
}

/// The capped read stops past the cap however the file moves:
/// a reader that extends the file to 50 GiB on its first call
/// still retains exactly the cap, and the over-cap outcome names
/// the growth instead of sizing from either stat.
#[test]
fn capped_read_stops_past_the_cap() {
    use std::os::unix::fs::FileExt as _;
    let (dir, _ro) = probe_tempfile("cap");
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(dir.join("probed.so"))
        .unwrap();
    let grown = Cell::new(false);
    let mut reader = |file: &std::fs::File, bytes: &mut [u8], offset: u64| {
        if !grown.get() {
            grown.set(true);
            file.set_len(50 * 1024 * 1024 * 1024).unwrap();
        }
        file.read_at(bytes, offset)
    };
    match read_object_bytes_capped(&file, &mut reader, 1024 * 1024).unwrap() {
        CappedRead::OverCap { prefix } => {
            assert_eq!(prefix.len(), 1024 * 1024);
            assert!(prefix.starts_with(b"p11scope-self-mapping-probe:page-one"));
        }
        CappedRead::Complete { .. } => panic!("a 50 GiB growth must not read complete"),
    }
}

#[test]
fn facts_reads_skip_the_identity_digest_while_identifying_reads_fill_it() {
    // Facts and snapshot queries parse the retained bytes without
    // identifying the file; hashing everything they touch costs a
    // full extra pass, so the plain capped read carries no digest
    // and only the digesting read fills one.
    let dir = std::env::temp_dir().join("p11scope-digest-split-probe");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("probe");
    std::fs::write(&path, b"p11scope digest split probe").unwrap();
    let file = std::fs::File::open(&path).unwrap();
    let mut reader =
        |file: &std::fs::File, bytes: &mut [u8], offset: u64| file.read_at(bytes, offset);
    match read_object_bytes_capped(&file, &mut reader, u64::MAX - 1).unwrap() {
        CappedRead::Complete { digest, .. } => {
            assert!(digest.is_none(), "facts reads carry no digest")
        }
        CappedRead::OverCap { .. } => panic!("a 25-byte file reads complete"),
    }
    let file = std::fs::File::open(&path).unwrap();
    let mut reader =
        |file: &std::fs::File, bytes: &mut [u8], offset: u64| file.read_at(bytes, offset);
    match read_object_bytes_capped_with_digest(&file, &mut reader, u64::MAX - 1).unwrap() {
        CappedRead::Complete {
            data,
            digest: Some(digest),
        } => {
            let mut expected = Sha256::new();
            expected.update(&data);
            assert_eq!(digest, <[u8; 32]>::from(expected.finalize()));
        }
        CappedRead::Complete { .. } => {
            panic!("identifying reads fill the digest")
        }
        CappedRead::OverCap { .. } => panic!("a 25-byte file reads complete"),
    }
    let _ = std::fs::remove_dir_all(&dir);
}

struct CountingBudget {
    spends: usize,
    recorded: u64,
}

impl ProbeBudget for CountingBudget {
    fn probe_expired(&mut self) -> bool {
        false
    }

    fn probe_allowed_io(&mut self, _operation_bytes: u64, wanted: usize) -> usize {
        wanted
    }

    fn probe_spend(&mut self) -> bool {
        self.spends += 1;
        true
    }

    fn probe_record_io(&mut self, bytes: usize) {
        self.recorded += bytes as u64;
    }
}

struct RefusingBudget;

impl ProbeBudget for RefusingBudget {
    fn probe_expired(&mut self) -> bool {
        false
    }

    fn probe_allowed_io(&mut self, _operation_bytes: u64, _wanted: usize) -> usize {
        0
    }

    fn probe_spend(&mut self) -> bool {
        false
    }

    fn probe_record_io(&mut self, _bytes: usize) {}
}

#[test]
fn equal_fd_and_maps_keys_accept_without_consulting_the_probe() {
    let (_dir, file) = probe_tempfile("equal");
    let probe = FakeSelfMappingProbe::new(true, None);
    let mut budget = UnboundedProbeBudget;
    assert!(opened_file_matches_maps(
        &file,
        overlay(41),
        overlay(41),
        &mut budget,
        &probe,
    ));
    assert_eq!(probe.overlay_checks.get(), 0);
    assert_eq!(probe.probes.get(), 0);
}

#[test]
fn overlay_probe_match_accepts_a_split_identity() {
    let (_dir, file) = probe_tempfile("match");
    let probe = FakeSelfMappingProbe::new(true, Some(backing_key()));
    let mut budget = UnboundedProbeBudget;
    assert!(opened_file_matches_maps(
        &file,
        overlay(41),
        backing_key(),
        &mut budget,
        &probe,
    ));
    assert_eq!(probe.probes.get(), 1);
}

#[test]
fn overlay_probe_mismatch_refuses() {
    let (_dir, file) = probe_tempfile("mismatch");
    let probe = FakeSelfMappingProbe::new(true, Some(overlay(43)));
    let mut budget = UnboundedProbeBudget;
    assert!(!opened_file_matches_maps(
        &file,
        overlay(41),
        backing_key(),
        &mut budget,
        &probe,
    ));
}

#[test]
fn non_overlay_mismatch_refuses_without_probing() {
    let (_dir, file) = probe_tempfile("non-overlay");
    let probe = FakeSelfMappingProbe::new(false, Some(backing_key()));
    let mut budget = UnboundedProbeBudget;
    assert!(!opened_file_matches_maps(
        &file,
        overlay(41),
        backing_key(),
        &mut budget,
        &probe,
    ));
    assert_eq!(probe.overlay_checks.get(), 1);
    assert_eq!(probe.probes.get(), 0);
}

#[test]
fn inconclusive_probe_refuses() {
    let (_dir, file) = probe_tempfile("inconclusive");
    let probe = FakeSelfMappingProbe::new(true, None);
    let mut budget = UnboundedProbeBudget;
    assert!(!opened_file_matches_maps(
        &file,
        overlay(41),
        backing_key(),
        &mut budget,
        &probe,
    ));
}

#[test]
fn overlay_probe_skips_unmappable_files_without_probing() {
    let dir = std::env::temp_dir().join(format!(
        "p11scope-manifest-probe-{}-empty",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("empty.so");
    std::fs::write(&path, b"").unwrap();
    let file = std::fs::File::open(&path).unwrap();
    let probe = FakeSelfMappingProbe::new(true, Some(backing_key()));
    let mut budget = UnboundedProbeBudget;
    assert!(!opened_file_matches_maps(
        &file,
        overlay(41),
        backing_key(),
        &mut budget,
        &probe,
    ));
    assert_eq!(probe.probes.get(), 0);
}

#[test]
fn self_mapped_fallback_key_returns_a_differing_probed_key() {
    let (_dir, file) = probe_tempfile("fallback");
    let probe = FakeSelfMappingProbe::new(true, Some(backing_key()));
    let mut budget = UnboundedProbeBudget;
    assert_eq!(
        self_mapped_fallback_key(&file, overlay(41), &mut budget, &probe),
        Some(backing_key())
    );
}

#[test]
fn self_mapped_fallback_key_stays_none_without_a_retry_worth_making() {
    let (_dir, file) = probe_tempfile("fallback-none");
    let mut budget = UnboundedProbeBudget;
    let refused = FakeSelfMappingProbe::new(false, Some(backing_key()));
    assert_eq!(
        self_mapped_fallback_key(&file, overlay(41), &mut budget, &refused),
        None
    );
    assert_eq!(refused.probes.get(), 0);
    let inconclusive = FakeSelfMappingProbe::new(true, None);
    assert_eq!(
        self_mapped_fallback_key(&file, overlay(41), &mut budget, &inconclusive),
        None
    );
    let same = FakeSelfMappingProbe::new(true, Some(overlay(41)));
    assert_eq!(
        self_mapped_fallback_key(&file, overlay(41), &mut budget, &same),
        None,
        "a probe that repeats the fd key must not trigger a same-key retry"
    );
}

#[test]
fn self_mapped_fallback_detailed_names_split_agree_and_inconclusive() {
    let (_dir, file) = probe_tempfile("fallback-detailed");
    let mut budget = UnboundedProbeBudget;
    let split = FakeSelfMappingProbe::new(true, Some(backing_key()));
    assert_eq!(
        self_mapped_fallback_detailed(&file, overlay(41), &mut budget, &split),
        SelfMappedFallback::Split(backing_key())
    );
    let same = FakeSelfMappingProbe::new(true, Some(overlay(41)));
    assert_eq!(
        self_mapped_fallback_detailed(&file, overlay(41), &mut budget, &same),
        SelfMappedFallback::Agrees
    );
    let inconclusive = FakeSelfMappingProbe::new(true, None);
    assert_eq!(
        self_mapped_fallback_detailed(&file, overlay(41), &mut budget, &inconclusive),
        SelfMappedFallback::Inconclusive
    );
    let off_overlay = FakeSelfMappingProbe::new(false, None);
    assert_eq!(
        self_mapped_fallback_detailed(&file, overlay(41), &mut budget, &off_overlay),
        SelfMappedFallback::Agrees,
        "off overlayfs no split is possible, so there is nothing to disclose"
    );
    assert_eq!(off_overlay.probes.get(), 0);
}

#[test]
fn self_mapped_fallback_detailed_agrees_for_unmappable_files() {
    let dir = std::env::temp_dir().join(format!(
        "p11scope-manifest-probe-{}-detailed-empty",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("empty.so");
    std::fs::write(&path, b"").unwrap();
    let file = std::fs::File::open(&path).unwrap();
    let probe = FakeSelfMappingProbe::new(true, None);
    let mut budget = UnboundedProbeBudget;
    assert_eq!(
        self_mapped_fallback_detailed(&file, overlay(41), &mut budget, &probe),
        SelfMappedFallback::Agrees,
        "a file with no mappable bytes has no rendering to leave unproven"
    );
    assert_eq!(probe.probes.get(), 0);
}

#[test]
fn probed_maps_line_parses_hex_devices_and_decimal_inodes() {
    // The measured 6.1 rendering: backing device 00:15, inode 712355.
    let line = b"7fb053667000-7fb05367c000 r--p 00000000 00:15 712355 \
                 /usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so";
    assert_eq!(
        parse_probed_maps_line(line, 0x7fb053667000),
        Ok(Some(ObjectKey {
            device: Device {
                major: 0,
                minor: 21
            },
            inode: 712355,
        }))
    );
    let upper = b"1000-2000 r--p 00000000 0A:fF 42 /lib/x.so";
    assert_eq!(
        parse_probed_maps_line(upper, 0x1000),
        Ok(Some(ObjectKey {
            device: Device {
                major: 10,
                minor: 255,
            },
            inode: 42,
        }))
    );
}

#[test]
fn probed_maps_line_matches_only_its_own_range() {
    let line = b"1000-2000 r--p 00000000 00:15 7 /lib/x.so";
    let key = ObjectKey {
        device: Device {
            major: 0,
            minor: 21,
        },
        inode: 7,
    };
    assert_eq!(parse_probed_maps_line(line, 0x1000), Ok(Some(key)));
    assert_eq!(parse_probed_maps_line(line, 0x1fff), Ok(Some(key)));
    assert_eq!(parse_probed_maps_line(line, 0x2000), Ok(None));
    assert_eq!(parse_probed_maps_line(line, 0x0fff), Ok(None));
    assert_eq!(parse_probed_maps_line(line, 0x3000), Ok(None));
}

#[test]
fn malformed_probed_maps_lines_fail_closed() {
    for line in [
        b"".as_slice(),
        b"1000-2000 r--p 00000000".as_slice(),
        b"1000-2000 r--p 00000000 00:15".as_slice(),
        b"1000_2000 r--p 00000000 00:15 7".as_slice(),
        b"zz-2000 r--p 00000000 00:15 7".as_slice(),
        b"2000-1000 r--p 00000000 00:15 7".as_slice(),
        b"1000-1000 r--p 00000000 00:15 7".as_slice(),
        b"1000-2000 r--p 00000000 0015 7".as_slice(),
        b"1000-2000 r--p 00000000 00:zz 7".as_slice(),
        b"1000-2000 r--p 00000000 00:15 xx".as_slice(),
        b"1000-2000 r--p 00000000 00:15 0x10".as_slice(),
        b"1000-2000 r--p 00000000 00:15 18446744073709551616".as_slice(),
    ] {
        assert_eq!(parse_probed_maps_line(line, 0x1000), Err(()), "{}", {
            String::from_utf8_lossy(line).into_owned()
        });
    }
}

/// Independent oracle for the real probe: map the file here and read the
/// kernel's own maps line for that address with a deliberately minimal
/// parse, so the probe's read path and parser are both checked. Compared
/// against the maps rendering, never fstat: on btrfs the same file's
/// st_dev (anonymous subvolume device, observed 0:37) differs from its
/// maps s_dev (observed 00:23) — the reason retained identity resolves
/// through mountinfo.
fn maps_key_for_fresh_mapping(file: &std::fs::File) -> ObjectKey {
    use std::os::fd::AsRawFd as _;

    let addr = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            4096,
            libc::PROT_READ,
            libc::MAP_PRIVATE,
            file.as_raw_fd(),
            0,
        )
    };
    assert_ne!(addr, libc::MAP_FAILED, "the oracle mapping must succeed");
    let addr = addr as u64;
    let text = std::fs::read_to_string("/proc/self/maps").unwrap();
    let mut found = None;
    for line in text.lines() {
        let mut fields = line.split_whitespace();
        let range = fields.next().unwrap();
        let (start, end) = range.split_once('-').unwrap();
        let (start, end) = (
            u64::from_str_radix(start, 16).unwrap(),
            u64::from_str_radix(end, 16).unwrap(),
        );
        if start <= addr && addr < end {
            let device = fields.nth(2).unwrap();
            let inode: u64 = fields.next().unwrap().parse().unwrap();
            let (major, minor) = device.split_once(':').unwrap();
            found = Some(ObjectKey {
                device: Device {
                    major: u64::from_str_radix(major, 16).unwrap(),
                    minor: u64::from_str_radix(minor, 16).unwrap(),
                },
                inode,
            });
            break;
        }
    }
    assert_eq!(unsafe { libc::munmap(addr as *mut libc::c_void, 4096) }, 0);
    found.expect("the fresh mapping has a maps line")
}

#[test]
fn real_probe_reports_the_key_maps_shows_for_a_plain_mapping() {
    let (_dir, file) = probe_tempfile("real");
    let mut budget = CountingBudget {
        spends: 0,
        recorded: 0,
    };
    let probed = KernelSelfMappingProbe
        .kernel_maps_key(&file, &mut budget)
        .expect("a plain temp file probes");
    assert!(
        budget.spends > 0 && budget.recorded > 0,
        "the probe's /proc/self/maps read is charged through the budget"
    );
    assert_eq!(probed, maps_key_for_fresh_mapping(&file));
    assert_eq!(
        probed.inode,
        {
            use std::os::unix::fs::MetadataExt as _;
            file.metadata().unwrap().ino()
        },
        "the same file keeps its inode in both renderings"
    );
}

#[test]
fn real_probe_refuses_an_empty_file() {
    let dir = std::env::temp_dir().join(format!(
        "p11scope-manifest-probe-{}-real-empty",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("empty.so");
    std::fs::write(&path, b"").unwrap();
    let file = std::fs::File::open(&path).unwrap();
    let mut budget = UnboundedProbeBudget;
    assert_eq!(
        KernelSelfMappingProbe.kernel_maps_key(&file, &mut budget),
        None
    );
}

#[test]
fn real_probe_refuses_an_unmappable_fd() {
    use std::os::unix::fs::OpenOptionsExt as _;

    let (dir, _) = probe_tempfile("real-opath");
    // O_PATH fds cannot back a mapping, so mmap fails and the probe is
    // inconclusive rather than wrong.
    let unmappable = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_CLOEXEC)
        .open(dir.join("probed.so"))
        .unwrap();
    let mut budget = UnboundedProbeBudget;
    assert_eq!(
        KernelSelfMappingProbe.kernel_maps_key(&unmappable, &mut budget),
        None
    );
}

#[test]
fn real_probe_refuses_when_the_budget_is_exhausted() {
    let (_dir, file) = probe_tempfile("real-refused");
    let mut budget = RefusingBudget;
    assert_eq!(
        KernelSelfMappingProbe.kernel_maps_key(&file, &mut budget),
        None
    );
}

/// Btrfs mount-table identity for one file: the measured `0:35`
/// rendering of a provider copy whose maps line reads `00:23`.
fn btrfs_fd_key() -> ObjectKey {
    ObjectKey {
        device: Device {
            major: 0,
            minor: 35,
        },
        inode: INODE,
    }
}

/// Btrfs maps-rendered identity for the same file: the measured
/// `00:23` rendering of the `btrfs_fd_key` mount-table identity.
fn btrfs_maps_key() -> ObjectKey {
    ObjectKey {
        device: Device {
            major: 0,
            minor: 23,
        },
        inode: INODE,
    }
}

/// Btrfs splits file identity like pre-6.8 overlayfs (the
/// mount-table device can differ from the maps rendering), so the
/// same kernel proof applies. Table over the split matrix with a
/// scripted probe, through all three consultation sites.
#[test]
fn btrfs_split_identity_consults_the_kernel_probe_like_overlay() {
    let (_dir, file) = probe_tempfile("btrfs");
    let mut budget = UnboundedProbeBudget;
    // (scripted rendering, match verdict, fallback key, fallback detail)
    for (key, matches, fallback, detailed) in [
        (
            Some(btrfs_maps_key()),
            true,
            Some(btrfs_maps_key()),
            SelfMappedFallback::Split(btrfs_maps_key()),
        ),
        (
            Some(btrfs_fd_key()),
            false,
            None,
            SelfMappedFallback::Agrees,
        ),
        (None, false, None, SelfMappedFallback::Inconclusive),
    ] {
        let probe = FakeSelfMappingProbe::new_btrfs(key);
        assert_eq!(
            opened_file_matches_maps(&file, btrfs_fd_key(), btrfs_maps_key(), &mut budget, &probe),
            matches,
            "match verdict for rendering {key:?}"
        );
        assert_eq!(
            self_mapped_fallback_key(&file, btrfs_fd_key(), &mut budget, &probe),
            fallback,
            "fallback key for rendering {key:?}"
        );
        assert_eq!(
            self_mapped_fallback_detailed(&file, btrfs_fd_key(), &mut budget, &probe),
            detailed,
            "fallback detail for rendering {key:?}"
        );
        assert_eq!(probe.probes.get(), 3, "every site consults for {key:?}");
    }
    // Neither filesystem splits: no consultation at all.
    let probe = FakeSelfMappingProbe::new(false, Some(btrfs_maps_key()));
    assert!(!opened_file_matches_maps(
        &file,
        btrfs_fd_key(),
        btrfs_maps_key(),
        &mut budget,
        &probe,
    ));
    assert_eq!(probe.probes.get(), 0);
    assert_eq!(
        self_mapped_fallback_detailed(&file, btrfs_fd_key(), &mut budget, &probe),
        SelfMappedFallback::Agrees
    );
}

/// The maps-key reader is sequential, not positional: under an
/// unbounded budget an always-Interrupted reader must stop at the
/// consecutive-interrupt bound instead of spinning forever, while a
/// hundred interrupts still read. The reader resumes with a valid
/// line, so losing the guard returns a key instead of failing.
#[test]
fn maps_key_reader_caps_consecutive_interrupts() {
    struct InterruptThenLine {
        faults: u32,
        line: &'static [u8],
        sent: bool,
    }
    impl std::io::Read for InterruptThenLine {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.faults > 0 {
                self.faults -= 1;
                return Err(std::io::Error::new(
                    std::io::ErrorKind::Interrupted,
                    "hostile",
                ));
            }
            if self.sent {
                return Ok(0);
            }
            self.sent = true;
            let count = self.line.len().min(buf.len());
            buf[..count].copy_from_slice(&self.line[..count]);
            Ok(count)
        }
    }
    const LINE: &[u8] = b"0000000000001000-0000000000002000 r--p 00000000 08:01 1234 /x\n";
    let mut budget = UnboundedProbeBudget;
    let mut storm = InterruptThenLine {
        faults: MAX_CONSECUTIVE_INTERRUPTED_READS + 1,
        line: LINE,
        sent: false,
    };
    assert_eq!(
        read_self_maps_key_for_reader(0x1500, &mut budget, &mut storm),
        None,
        "the hundred-first consecutive interrupt refuses"
    );
    let mut tolerated = InterruptThenLine {
        faults: MAX_CONSECUTIVE_INTERRUPTED_READS,
        line: LINE,
        sent: false,
    };
    assert!(
        read_self_maps_key_for_reader(0x1500, &mut budget, &mut tolerated).is_some(),
        "a hundred interrupts still read"
    );
}

#[test]
fn maps_key_reader_clamps_an_over_reporting_reader() {
    struct OverReport {
        line: &'static [u8],
        sent: bool,
    }
    impl std::io::Read for OverReport {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.sent {
                return Ok(0);
            }
            self.sent = true;
            // Fills honestly, reports past the offer: the count must
            // clamp to the offered slice, never panic the slice.
            let count = self.line.len().min(buf.len());
            buf[..count].copy_from_slice(&self.line[..count]);
            Ok(buf.len() + 10)
        }
    }
    const LINE: &[u8] = b"0000000000001000-0000000000002000 r--p 00000000 08:01 1234 /x\n";
    let mut budget = UnboundedProbeBudget;
    let mut lying = OverReport {
        line: LINE,
        sent: false,
    };
    assert!(
        read_self_maps_key_for_reader(0x1500, &mut budget, &mut lying).is_some(),
        "an over-reported count clamps instead of panicking"
    );
}

/// The whole-file inspection names unparseable bytes exactly: inputs
/// too short to carry a magic refuse with `Could not read file
/// magic`, longer non-magic bytes with `Unknown file magic`, and a
/// real object identifies with the digest of its bytes. The byte
/// shapes mirror the heldfile read corpus, whose parse-outcome table
/// this owner-side pin succeeds.
#[test]
fn inspect_parse_refusals_name_the_unparseable_bytes() {
    use std::os::unix::fs::FileExt as _;

    let dir = std::env::temp_dir().join(format!("p11scope-parse-pin-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let block = [0xA5u8; 4096];
    for (name, bytes, expected) in [
        (
            "empty",
            b"".as_slice(),
            "not parseable as an ELF object: Could not read file magic",
        ),
        (
            "one",
            b"X".as_slice(),
            "not parseable as an ELF object: Could not read file magic",
        ),
        (
            "text",
            b"not an ELF at all".as_slice(),
            "not parseable as an ELF object: Unknown file magic",
        ),
        (
            "block",
            block.as_slice(),
            "not parseable as an ELF object: Unknown file magic",
        ),
    ] {
        let path = dir.join(name);
        std::fs::write(&path, bytes).unwrap();
        let file = std::fs::File::open(&path).unwrap();
        let error =
            inspect_file_with_reader(&file, |file, bytes, offset| file.read_at(bytes, offset))
                .unwrap_err();
        assert_eq!(error, expected, "{name}");
    }
    let file = open_object(Path::new("/bin/sh")).unwrap();
    let inspected = inspect_file(&file).unwrap();
    let mut hasher = Sha256::new();
    hasher.update(std::fs::read("/bin/sh").unwrap());
    assert_eq!(
        inspected.identity.sha256.as_deref(),
        Some(hex(&hasher.finalize()).as_str()),
        "a real object identifies with the digest of its bytes"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// The constant table for the held-file ownership swap: every bound
/// the forwarded whole-object read shares with its old body. The
/// names, types and values are pinned on both sides — the crate's
/// whole-read loop on one side, this crate's capped loop (which
/// keeps its own interrupt bound) on the other — so a drift on
/// either side fails here, not in a far-away read test.
#[test]
fn swapped_read_constants_match_the_shared_owner() {
    let retained: u64 = scopekit_heldfile::MAX_RETAINED_OBJECT_BYTES;
    assert_eq!(retained, 1024 * 1024 * 1024, "retained backstop");
    let chunk: usize = scopekit_heldfile::READ_CHUNK_BYTES;
    assert_eq!(chunk, 1024 * 1024, "read chunk");
    let held_interrupts: u32 = scopekit_heldfile::MAX_CONSECUTIVE_INTERRUPTED_READS;
    let capped_interrupts: u32 = crate::io_capped::MAX_CONSECUTIVE_INTERRUPTED_READS;
    assert_eq!(held_interrupts, capped_interrupts, "interrupt bound agrees");
    assert_eq!(capped_interrupts, 100, "interrupt bound value");
}

/// The probe-budget re-export is the shared type, not a twin: this
/// compiles only when both names resolve to `scopekit_heldfile`
/// (which re-exports `scopekit_credit::probe`).
#[test]
fn probe_budget_names_resolve_to_the_shared_crate_types() {
    fn same_type<T>(_: T, _: T) {}
    same_type(
        UnboundedProbeBudget,
        scopekit_heldfile::UnboundedProbeBudget,
    );
    fn same_trait<T: scopekit_heldfile::ProbeBudget + ?Sized>() {}
    same_trait::<dyn ProbeBudget>();
}
