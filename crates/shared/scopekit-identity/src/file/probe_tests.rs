//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
use super::*;
use scopekit_heldfile::UnboundedProbeBudget;
use std::cell::Cell;

/// A scripted self-mapping probe: `overlay`/`btrfs` answer the
/// filesystem questions and `key` answers the kernel-rendered maps key,
/// counting consultations. Real overlayfs/btrfs splits are unmountable
/// without privileges, so unit tests script the kernel side.
struct FakeSelfMappingProbe {
    overlay: bool,
    btrfs: bool,
    key: Option<MapsFileKey>,
    overlay_checks: Cell<usize>,
    btrfs_checks: Cell<usize>,
    probes: Cell<usize>,
}

impl FakeSelfMappingProbe {
    fn new(overlay: bool, key: Option<MapsFileKey>) -> Self {
        Self {
            overlay,
            btrfs: false,
            key,
            overlay_checks: Cell::new(0),
            btrfs_checks: Cell::new(0),
            probes: Cell::new(0),
        }
    }

    fn new_btrfs(key: Option<MapsFileKey>) -> Self {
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
    ) -> Option<MapsFileKey> {
        self.probes.set(self.probes.get() + 1);
        self.key
    }
}

/// The inode a two-container docker run really produced for one shared
/// image-layer object.
const INODE: u64 = 56_317_450;

fn overlay(minor: u64) -> MapsFileKey {
    MapsFileKey::from_row(0, minor, INODE)
}

/// The backing identity a pre-6.8 kernel prints for an overlay mapping:
/// `00:15` is 0:21, the measured 6.1 rendering of the `overlay(41)` fd.
fn backing_key() -> MapsFileKey {
    MapsFileKey::from_row(0, 21, INODE)
}

/// A real file on a real filesystem for probe fixtures. Uses the process
/// temp dir so the repo's `TMPDIR` lane override applies.
fn probe_tempfile(name: &str) -> (std::path::PathBuf, std::fs::File) {
    let dir = std::env::temp_dir().join(format!(
        "scopekit-identity-probe-{}-{name}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("probed.so");
    std::fs::write(&path, "p11scope-self-mapping-probe:page-one").unwrap();
    let file = std::fs::File::open(&path).unwrap();
    (dir, file)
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
        "scopekit-identity-probe-{}-empty",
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
        "scopekit-identity-probe-{}-detailed-empty",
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
        Ok(Some(MapsFileKey::from_row(0, 21, 712355)))
    );
    let upper = b"1000-2000 r--p 00000000 0A:fF 42 /lib/x.so";
    assert_eq!(
        parse_probed_maps_line(upper, 0x1000),
        Ok(Some(MapsFileKey::from_row(10, 255, 42)))
    );
}

#[test]
fn probed_maps_line_matches_only_its_own_range() {
    let line = b"1000-2000 r--p 00000000 00:15 7 /lib/x.so";
    let key = MapsFileKey::from_row(0, 21, 7);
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
fn maps_key_for_fresh_mapping(file: &std::fs::File) -> MapsFileKey {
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
            found = Some(MapsFileKey::from_row(
                u64::from_str_radix(major, 16).unwrap(),
                u64::from_str_radix(minor, 16).unwrap(),
                inode,
            ));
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
        probed.ino,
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
        "scopekit-identity-probe-{}-real-empty",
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
fn btrfs_fd_key() -> MapsFileKey {
    MapsFileKey::from_row(0, 35, INODE)
}

/// Btrfs maps-rendered identity for the same file: the measured
/// `00:23` rendering of the `btrfs_fd_key` mount-table identity.
fn btrfs_maps_key() -> MapsFileKey {
    MapsFileKey::from_row(0, 23, INODE)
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

#[test]
fn maps_key_reader_refuses_a_megabyte_without_newline() {
    // A well-formed line past the single-line cap refuses: without the cap
    // it would parse and match.
    let mut huge = b"1000-2000 r-xp 0000 08:01 7 /".to_vec();
    huge.extend(vec![b'p'; 2 * 1024 * 1024]);
    huge.push(b'\n');
    let mut budget = UnboundedProbeBudget;
    assert_eq!(
        read_self_maps_key_for_reader(0x1000, &mut budget, &mut &huge[..]),
        None
    );
}

#[test]
fn self_mapped_fallback_reports_inconclusive_on_stat_errors() {
    use std::os::unix::io::FromRawFd as _;

    // A fd whose metadata cannot be read (EBADF here): the probe's
    // `false` answers are untrustworthy, so the fallback is
    // inconclusive (disclosed) rather than agreeing. A high fd
    // number is deterministically closed (`-1` trips the
    // `OwnedFd` constructor assert); the file is never closed and
    // only stat-like calls touch it.
    let bad = std::mem::ManuallyDrop::new(unsafe { std::fs::File::from_raw_fd(987_654) });
    assert!(bad.metadata().is_err(), "the bad fd must fail metadata");
    let key = MapsFileKey::from_row(0, 0, 0);
    let mut budget = UnboundedProbeBudget;
    assert_eq!(
        self_mapped_fallback_detailed(&bad, key, &mut budget, &KernelSelfMappingProbe),
        SelfMappedFallback::Inconclusive,
        "a stat failure leaves the maps rendering unproven"
    );

    // Control: a real file on a working filesystem never reports
    // inconclusive from the live probe.
    let (_dir, file) = probe_tempfile("fallback-control");
    assert_ne!(
        self_mapped_fallback_detailed(&file, key, &mut budget, &KernelSelfMappingProbe),
        SelfMappedFallback::Inconclusive,
        "a statable file decides (agree or split), never inconclusive"
    );
}
