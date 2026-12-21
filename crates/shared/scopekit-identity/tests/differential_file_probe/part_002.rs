
use probe_fixtures::{ErrProbe, FakeProbe};

fn to_oracle(key: MapsFileKey) -> oracle::ObjectKey {
    oracle::ObjectKey {
        device: oracle::Device {
            major: key.dev.major,
            minor: key.dev.minor,
        },
        inode: key.ino,
    }
}

/// A budget counting spends and recorded bytes, refusing nothing.
#[derive(Default)]
struct CountingBudget {
    spends: u32,
    recorded: u64,
}

impl scopekit_identity::file::probe::ProbeBudget for CountingBudget {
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

impl oracle::ProbeBudget for CountingBudget {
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

/// A budget refusing in exactly one configured way.
struct RefusingBudget {
    expired: bool,
    spend: bool,
    allowed: usize,
}

impl RefusingBudget {
    fn expired() -> Self {
        Self {
            expired: true,
            spend: true,
            allowed: 4096,
        }
    }
    fn no_spend() -> Self {
        Self {
            expired: false,
            spend: false,
            allowed: 4096,
        }
    }
    fn no_io() -> Self {
        Self {
            expired: false,
            spend: true,
            allowed: 0,
        }
    }
}

impl scopekit_identity::file::probe::ProbeBudget for RefusingBudget {
    fn probe_expired(&mut self) -> bool {
        self.expired
    }
    fn probe_allowed_io(&mut self, _operation_bytes: u64, _wanted: usize) -> usize {
        self.allowed
    }
    fn probe_spend(&mut self) -> bool {
        self.spend
    }
    fn probe_record_io(&mut self, _bytes: usize) {}
}

impl oracle::ProbeBudget for RefusingBudget {
    fn probe_expired(&mut self) -> bool {
        self.expired
    }
    fn probe_allowed_io(&mut self, _operation_bytes: u64, _wanted: usize) -> usize {
        self.allowed
    }
    fn probe_spend(&mut self) -> bool {
        self.spend
    }
    fn probe_record_io(&mut self, _bytes: usize) {}
}

/// A scripted `Read`: yields `chunks` in order, fails the read at
/// `fail_at` (0-based) with `fail_kind`, then ends.
struct ScriptRead {
    chunks: std::collections::VecDeque<Vec<u8>>,
    fail_at: Option<usize>,
    fail_kind: std::io::ErrorKind,
    reads: usize,
}

impl ScriptRead {
    fn new(chunks: Vec<&[u8]>) -> Self {
        Self {
            chunks: chunks.into_iter().map(|chunk| chunk.to_vec()).collect(),
            fail_at: None,
            fail_kind: std::io::ErrorKind::Other,
            reads: 0,
        }
    }

    fn failing(chunks: Vec<&[u8]>, fail_at: usize, fail_kind: std::io::ErrorKind) -> Self {
        let mut script = Self::new(chunks);
        script.fail_at = Some(fail_at);
        script.fail_kind = fail_kind;
        script
    }
}

impl std::io::Read for ScriptRead {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        let index = self.reads;
        self.reads += 1;
        if self.fail_at == Some(index) {
            return Err(std::io::Error::new(self.fail_kind, "scripted read failure"));
        }
        match self.chunks.pop_front() {
            Some(chunk) => {
                let take = chunk.len().min(out.len());
                out[..take].copy_from_slice(&chunk[..take]);
                if take < chunk.len() {
                    self.chunks.push_front(chunk[take..].to_vec());
                }
                Ok(take)
            }
            None => Ok(0),
        }
    }
}

fn maps_line(start: u64, end: u64, major: &str, minor: &str, ino: u64) -> Vec<u8> {
    format!("{start:x}-{end:x} r--p 00000000 {major}:{minor} {ino} /lib/x.so\n").into_bytes()
}

/// One crafted reader case: input bytes, probed address, expected key,
/// and the arm it pins.
type ReaderCase<'a> = (Vec<u8>, u64, Option<(u64, u64, u64)>, &'a str);

#[test]
fn fd_classification_matches_oracle_on_live_files() {
    // Tmpfs is neither overlay nor btrfs; the lane host's btrfs file
    // is btrfs and not overlay. No overlay mount exists on the host,
    // so the overlay-true arm rests on the token-identical comparison
    // plus the live-pinned magic (same coverage as the manifest's own
    // scripted-probe tests).
    let shm_path = std::path::PathBuf::from(format!(
        "/dev/shm/p11scope-identity-probe-{}",
        std::process::id()
    ));
    std::fs::write(&shm_path, "tmpfs").unwrap();
    let shm = std::fs::File::open(&shm_path).unwrap();
    assert_eq!(fd_is_on_overlayfs(&shm), oracle::fd_is_on_overlayfs(&shm));
    assert_eq!(fd_is_on_btrfs(&shm), oracle::fd_is_on_btrfs(&shm));
    assert!(!fd_is_on_overlayfs(&shm) && !fd_is_on_btrfs(&shm));

    let (path, file) = probe_tempfile("classify");
    assert_eq!(fd_is_on_overlayfs(&file), oracle::fd_is_on_overlayfs(&file));
    assert_eq!(fd_is_on_btrfs(&file), oracle::fd_is_on_btrfs(&file));
    // The `TMPDIR` lane dir lives on the host rootfs; whatever it is,
    // both sides agree (the assertion above). This host is btrfs:
    // assert the shape when the magic says so, never blindly.
    let mut buf = std::mem::MaybeUninit::<libc::statfs>::uninit();
    use std::os::fd::AsRawFd as _;
    assert_eq!(
        unsafe { libc::fstatfs(file.as_raw_fd(), buf.as_mut_ptr()) },
        0
    );
    #[allow(clippy::unnecessary_cast)]
    let magic = unsafe { buf.assume_init().f_type } as u64 & 0xffff_ffff;
    assert_eq!(
        fd_is_on_btrfs(&file),
        magic == scopekit_identity::file::allowlist::BTRFS_SUPER_MAGIC
    );
    std::fs::remove_file(&shm_path).ok();
    std::fs::remove_file(&path).ok();
}

#[test]
fn mappable_bytes_matches_oracle_on_empty_and_full() {
    let (path, file) = probe_tempfile("mappable");
    assert_eq!(has_mappable_bytes(&file), oracle::has_mappable_bytes(&file));
    assert!(has_mappable_bytes(&file));
    let empty_path = path.with_extension("empty");
    std::fs::write(&empty_path, b"").unwrap();
    let empty = std::fs::File::open(&empty_path).unwrap();
    assert_eq!(
        has_mappable_bytes(&empty),
        oracle::has_mappable_bytes(&empty)
    );
    assert!(!has_mappable_bytes(&empty));
    std::fs::remove_file(&path).ok();
    std::fs::remove_file(&empty_path).ok();
}

#[test]
fn kernel_render_matches_oracle_and_live_manifest() {
    let (path, file) = probe_tempfile("render");
    let mut budget = UnboundedProbeBudget;
    let mut oracle_budget = oracle::UnboundedProbeBudget;
    let mut live_budget = p11scope_manifest::identity::UnboundedProbeBudget;
    let got = kernel_maps_key_for(&file, &mut budget);
    let want = oracle::kernel_maps_key_for(&file, &mut oracle_budget);
    let live = p11scope_manifest::identity::kernel_maps_key_for(&file, &mut live_budget);
    let got = got.expect("a mapped temp file must render");
    let want = want.expect("the oracle must render the same file");
    let live = live.expect("the live manifest probe must render too");
    assert_eq!(
        (got.dev.major, got.dev.minor, got.ino),
        (want.device.major, want.device.minor, want.inode)
    );
    assert_eq!(
        (got.dev.major, got.dev.minor, got.ino),
        (live.device.major, live.device.minor, live.inode)
    );
    use std::os::unix::fs::MetadataExt as _;
    assert_eq!(got.ino, file.metadata().unwrap().ino());
    // The probe mapping does not linger on any side. Match the full
    // temp path: parallel tests map same-named files in their own dirs.
    let maps = std::fs::read_to_string("/proc/self/maps").unwrap();
    let path_text = path.to_str().unwrap().to_string();
    assert!(!maps.lines().any(|line| line.contains(&path_text)));
    // An empty file renders nothing on all three.
    let empty_path = path.with_extension("empty");
    std::fs::write(&empty_path, b"").unwrap();
    let empty = std::fs::File::open(&empty_path).unwrap();
    assert_eq!(kernel_maps_key_for(&empty, &mut budget), None);
    assert_eq!(
        oracle::kernel_maps_key_for(&empty, &mut oracle_budget),
        None
    );
    std::fs::remove_file(&path).ok();
    std::fs::remove_file(&empty_path).ok();
}

#[test]
fn self_maps_reader_matrix_matches_oracle() {
    // Crafted inputs over the 0x1000-0x2000 target: matches, misses,
    // every malformed arm, and the unterminated tail.
    let target = maps_line(0x1000, 0x2000, "00", "23", 45598);
    let other = maps_line(0x3000, 0x4000, "08", "01", 42);
    let malformed_start = b"zzzz-2000 r--p 00000000 00:23 45598 /lib/x.so\n".to_vec();
    let malformed_range = b"2000-1000 r--p 00000000 00:23 45598 /lib/x.so\n".to_vec();
    let malformed_dev = b"1000-2000 r--p 00000000 00 45598 /lib/x.so\n".to_vec();
    let malformed_hex = b"1000-2000 r--p 00000000 0g:23 45598 /lib/x.so\n".to_vec();
    let malformed_ino = b"1000-2000 r--p 00000000 00:23 45x98 /lib/x.so\n".to_vec();
    let short = b"1000-2000 r--p\n".to_vec();
    let unterminated = b"1000-2000 r--p 00000000 00:23 45598 /lib/x.so".to_vec();
    let cases: Vec<ReaderCase<'_>> = vec![
        (
            target.clone(),
            0x1000,
            Some((0, 0x23, 45598)),
            "match at range start",
        ),
        (
            target.clone(),
            0x1fff,
            Some((0, 0x23, 45598)),
            "match at range end - 1",
        ),
        (target.clone(), 0x2000, None, "range end excludes"),
        (target.clone(), 0xfff, None, "range start excludes below"),
        (
            [other.clone(), target.clone()].concat(),
            0x1500,
            Some((0, 0x23, 45598)),
            "match after a miss",
        ),
        (other.clone(), 0x1500, None, "miss only"),
        (vec![], 0x1500, None, "empty input"),
        (
            [malformed_start.clone(), target.clone()].concat(),
            0x1500,
            None,
            "malformed first fails closed",
        ),
        (
            [target.clone(), malformed_start.clone()].concat(),
            0x1500,
            Some((0, 0x23, 45598)),
            "match returns before later garbage",
        ),
        (malformed_range.clone(), 0x1500, None, "start >= end"),
        (
            malformed_dev.clone(),
            0x1500,
            None,
            "device without a colon",
        ),
        (malformed_hex.clone(), 0x1500, None, "non-hex device"),
        (malformed_ino.clone(), 0x1500, None, "non-decimal inode"),
        (short.clone(), 0x1500, None, "too few fields"),
        (
            unterminated.clone(),
            0x1500,
            Some((0, 0x23, 45598)),
            "unterminated tail still parses",
        ),
    ];
    for (input, addr, expected, why) in &cases {
        let mut budget = UnboundedProbeBudget;
        let mut oracle_budget = oracle::UnboundedProbeBudget;
        let mut reader = ScriptRead::new(vec![input]);
        let mut oracle_reader = ScriptRead::new(vec![input]);
        let got = read_self_maps_key_for_reader(*addr, &mut budget, &mut reader);
        let want =
            oracle::read_self_maps_key_for_reader(*addr, &mut oracle_budget, &mut oracle_reader);
        assert_eq!(
            got.map(|key| (key.dev.major, key.dev.minor, key.ino)),
            want.map(|key| (key.device.major, key.device.minor, key.inode)),
            "{why}: crate vs oracle"
        );
        assert_eq!(
            got.map(|key| (key.dev.major, key.dev.minor, key.ino)),
            *expected,
            "{why}: expected"
        );
    }
    // The live `/proc/self/maps` arm agrees too, on a real mapping.
    let (path, file) = probe_tempfile("reader-live");
    use std::os::fd::AsRawFd as _;
    let base = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            4096,
            libc::PROT_READ,
            libc::MAP_PRIVATE,
            file.as_raw_fd(),
            0,
        )
    };
    assert_ne!(base, libc::MAP_FAILED);
    let mut budget = UnboundedProbeBudget;
    let mut oracle_budget = oracle::UnboundedProbeBudget;
    let got = read_self_maps_key_for(base as u64, &mut budget).unwrap();
    let want = oracle::read_self_maps_key_for(base as u64, &mut oracle_budget).unwrap();
    assert_eq!(
        (got.dev.major, got.dev.minor, got.ino),
        (want.device.major, want.device.minor, want.inode)
    );
    unsafe {
        libc::munmap(base, 4096);
    }
    std::fs::remove_file(&path).ok();
}

#[test]
fn reader_refusals_and_interrupt_match_oracle() {
    let target = maps_line(0x1000, 0x2000, "00", "23", 45598);
    // Every refusal arm returns None on both sides.
    for (make, why) in [
        (RefusingBudget::expired as fn() -> RefusingBudget, "expired"),
        (
            RefusingBudget::no_spend as fn() -> RefusingBudget,
            "no spend",
        ),
        (RefusingBudget::no_io as fn() -> RefusingBudget, "no io"),
    ] {
        let mut budget = make();
        let mut oracle_budget = make();
        let mut reader = ScriptRead::new(vec![&target]);
        let mut oracle_reader = ScriptRead::new(vec![&target]);
        assert_eq!(
            read_self_maps_key_for_reader(0x1500, &mut budget, &mut reader),
            None,
            "{why}"
        );
        assert_eq!(
            oracle::read_self_maps_key_for_reader(0x1500, &mut oracle_budget, &mut oracle_reader),
            None,
            "{why} (oracle)"
        );
    }
    // An interrupted read retries; a failed read refuses.
    for (fail_kind, expected, why) in [
        (std::io::ErrorKind::Interrupted, true, "interrupted retries"),
        (std::io::ErrorKind::Other, false, "failed read refuses"),
    ] {
        let mut budget = UnboundedProbeBudget;
        let mut oracle_budget = oracle::UnboundedProbeBudget;
        let mut reader = ScriptRead::failing(vec![&target], 0, fail_kind);
        let mut oracle_reader = ScriptRead::failing(vec![&target], 0, fail_kind);
        let got = read_self_maps_key_for_reader(0x1500, &mut budget, &mut reader);
        let want =
            oracle::read_self_maps_key_for_reader(0x1500, &mut oracle_budget, &mut oracle_reader);
        assert_eq!(got.is_some(), expected, "{why}");
        assert_eq!(got.is_some(), want.is_some(), "{why} (oracle)");
    }
    // A megabyte without a newline is not a maps line.
    let big = vec![b'x'; 1024 * 1024 + 1];
    let mut budget = UnboundedProbeBudget;
    let mut oracle_budget = oracle::UnboundedProbeBudget;
    let mut reader = ScriptRead::new(vec![&big]);
    let mut oracle_reader = ScriptRead::new(vec![&big]);
    assert_eq!(
        read_self_maps_key_for_reader(0x1500, &mut budget, &mut reader),
        None
    );
    assert_eq!(
        oracle::read_self_maps_key_for_reader(0x1500, &mut oracle_budget, &mut oracle_reader),
        None
    );
}

/// A reader that reports `Interrupted` on every read: the signal
/// storm (or hostile reader) the consecutive-interrupt bound stops.
/// It counts its reads and panics past a hard stop, so a removed or
/// inflated bound fails the test instead of hanging it.
struct StormRead {
    reads: u32,
}

impl std::io::Read for StormRead {
    fn read(&mut self, _out: &mut [u8]) -> std::io::Result<usize> {
        self.reads += 1;
        assert!(
            self.reads <= 10_000,
            "the interrupt bound never stopped the reader"
        );
        Err(std::io::Error::new(
            std::io::ErrorKind::Interrupted,
            "storm",
        ))
    }
}

#[test]
fn interrupt_storm_stops_at_the_bound_on_both_sides() {
    // `interrupted > BOUND` returns on the (BOUND + 1)th report: exactly
    // that many reads, no more (a larger bound), no fewer (an off-by-one).
    let expected = MAX_CONSECUTIVE_INTERRUPTED_READS + 1;
    let mut budget = UnboundedProbeBudget;
    let mut oracle_budget = oracle::UnboundedProbeBudget;
    let mut storm = StormRead { reads: 0 };
    assert_eq!(
        read_self_maps_key_for_reader(0x1500, &mut budget, &mut storm),
        None
    );
    assert_eq!(storm.reads, expected, "crate read count");
    let mut oracle_storm = StormRead { reads: 0 };
    assert_eq!(
        oracle::read_self_maps_key_for_reader(0x1500, &mut oracle_budget, &mut oracle_storm),
        None
    );
    assert_eq!(oracle_storm.reads, expected, "oracle read count");
}

/// A reader with scripted phases: 70 `Interrupted`s, one data byte
/// (progress resets the consecutive-interrupt count), 70 more
/// `Interrupted`s, then the rest of the target. 140 interrupts in
/// total but never 101 running: both sides must return the key, while
/// a counter without the reset gives up at 101 and returns `None`.
struct FlakyRead {
    interrupts: u32,
    data: Vec<u8>,
    pos: usize,
    phase: u8,
}

impl std::io::Read for FlakyRead {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        match self.phase {
            0 => {
                self.interrupts += 1;
                if self.interrupts >= 70 {
                    self.phase = 1;
                }
                Err(std::io::Error::new(
                    std::io::ErrorKind::Interrupted,
                    "flaky",
                ))
            }
            1 => {
                out[0] = self.data[0];
                self.pos = 1;
                self.phase = 2;
                self.interrupts = 0;
                Ok(1)
            }
            2 => {
                self.interrupts += 1;
                if self.interrupts >= 70 {
                    self.phase = 3;
                }
                Err(std::io::Error::new(
                    std::io::ErrorKind::Interrupted,
                    "flaky",
                ))
            }
            _ => {
                if self.pos >= self.data.len() {
                    return Ok(0);
                }
                let n = (self.data.len() - self.pos).min(out.len());
                out[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
                self.pos += n;
                Ok(n)
            }
        }
    }
}

#[test]
fn scattered_interrupts_reset_the_bound_on_both_sides() {
    let target = maps_line(0x1000, 0x2000, "00", "23", 45598);
    let mut budget = UnboundedProbeBudget;
    let mut oracle_budget = oracle::UnboundedProbeBudget;
    let mut reader = FlakyRead {
        interrupts: 0,
        data: target.clone(),
        pos: 0,
        phase: 0,
    };
    let mut oracle_reader = FlakyRead {
        interrupts: 0,
        data: target.clone(),
        pos: 0,
        phase: 0,
    };
    let got = read_self_maps_key_for_reader(0x1500, &mut budget, &mut reader);
    let want =
        oracle::read_self_maps_key_for_reader(0x1500, &mut oracle_budget, &mut oracle_reader);
    assert_eq!(
        got.map(|key| (key.dev.major, key.dev.minor, key.ino)),
        want.map(|key| (key.device.major, key.device.minor, key.inode)),
        "crate vs oracle"
    );
    assert_eq!(
        got.map(|key| (key.dev.major, key.dev.minor, key.ino)),
        Some((0, 0x23, 45598)),
        "expected"
    );
}

/// A reader that reports more bytes than offered: the implementations
/// clamp to the offered slice instead of panicking.
struct LyingRead {
    data: Vec<u8>,
    lied: bool,
}

impl std::io::Read for LyingRead {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        if self.data.is_empty() {
            return Ok(0);
        }
        if !self.lied {
            self.lied = true;
            let n = self.data.len().min(out.len());
            out[..n].copy_from_slice(&self.data[..n]);
            self.data.drain(..n);
            return Ok(out.len() + 7000);
        }
        let n = self.data.len().min(out.len());
        out[..n].copy_from_slice(&self.data[..n]);
        self.data.drain(..n);
        Ok(n)
    }
}

#[test]
fn over_reported_reads_are_clamped_on_both_sides() {
    let target = maps_line(0x1000, 0x2000, "00", "23", 45598);
    let mut budget = UnboundedProbeBudget;
    let mut oracle_budget = oracle::UnboundedProbeBudget;
    let mut reader = LyingRead {
        data: target.clone(),
        lied: false,
    };
    let mut oracle_reader = LyingRead {
        data: target.clone(),
        lied: false,
    };
    let got = read_self_maps_key_for_reader(0x1500, &mut budget, &mut reader);
    let want =
        oracle::read_self_maps_key_for_reader(0x1500, &mut oracle_budget, &mut oracle_reader);
    assert_eq!(
        got.map(|key| (key.dev.major, key.dev.minor, key.ino)),
        want.map(|key| (key.device.major, key.device.minor, key.inode)),
        "crate vs oracle"
    );
    assert_eq!(
        got.map(|key| (key.dev.major, key.dev.minor, key.ino)),
        Some((0, 0x23, 45598)),
        "expected"
    );
}

#[test]
fn interrupt_bound_matches_the_manifest_loop_bound() {
    assert_eq!(
        MAX_CONSECUTIVE_INTERRUPTED_READS,
        p11scope_manifest::io_capped::MAX_CONSECUTIVE_INTERRUPTED_READS
    );
    assert_eq!(
        oracle::MAX_CONSECUTIVE_INTERRUPTED_READS,
        p11scope_manifest::io_capped::MAX_CONSECUTIVE_INTERRUPTED_READS
    );
}

#[test]
fn reader_charges_match_oracle_exactly() {
    let other = maps_line(0x3000, 0x4000, "08", "01", 42);
    let target = maps_line(0x1000, 0x2000, "00", "23", 45598);
    let input = [other, target].concat();
    let mut budget = CountingBudget::default();
    let mut oracle_budget = CountingBudget::default();
    let mut reader = ScriptRead::new(vec![&input]);
    let mut oracle_reader = ScriptRead::new(vec![&input]);
    let got = read_self_maps_key_for_reader(0x1500, &mut budget, &mut reader);
    let want =
        oracle::read_self_maps_key_for_reader(0x1500, &mut oracle_budget, &mut oracle_reader);
    assert!(got.is_some() && want.is_some());
    // One unit for the chunk, one per line consumed: identical charges.
    assert_eq!(
        (budget.spends, budget.recorded),
        (oracle_budget.spends, oracle_budget.recorded)
    );
    assert_eq!(budget.spends, 3);
    assert_eq!(budget.recorded, input.len() as u64);
}

#[test]
fn opened_matches_matrix_and_consultation_match_oracle() {
    let (path, file) = probe_tempfile("opened");
    let fd = MapsFileKey::from_row(0, 41, 100);
    let maps = MapsFileKey::from_row(0, 21, 100);
    // Each case: (overlay, btrfs, answer, fd, maps, expected, fs-calls, render-calls).
    let cases = [
        // Equal keys accept without consulting the probe at all.
        (
            false,
            false,
            None,
            fd,
            fd,
            true,
            0u32,
            0u32,
            "equal accepts unconsulted",
        ),
        // A split on a plain filesystem refuses without rendering.
        (
            false,
            false,
            Some(maps),
            fd,
            maps,
            false,
            2,
            0,
            "plain split refuses",
        ),
        // Overlay splits render and compare.
        (
            true,
            false,
            Some(maps),
            fd,
            maps,
            true,
            1,
            1,
            "overlay match",
        ),
        (
            true,
            false,
            Some(fd),
            fd,
            maps,
            false,
            1,
            1,
            "overlay mismatch",
        ),
        (
            true,
            false,
            None,
            fd,
            maps,
            false,
            1,
            1,
            "overlay inconclusive",
        ),
        // Btrfs splits render like overlay.
        (false, true, Some(maps), fd, maps, true, 2, 1, "btrfs match"),
    ];
    for (overlay, btrfs, answer, fd, maps, expected, fs_calls, render_calls, why) in cases {
        let probe = FakeProbe::new(overlay, btrfs, answer);
        let oracle_probe = FakeProbe::new(overlay, btrfs, answer);
        let mut budget = UnboundedProbeBudget;
        let mut oracle_budget = oracle::UnboundedProbeBudget;
        let got = opened_file_matches_maps(&file, fd, maps, &mut budget, &probe);
        let want = oracle::opened_file_matches_maps(
            &file,
            to_oracle(fd),
            to_oracle(maps),
            &mut oracle_budget,
            &oracle_probe,
        );
        assert_eq!(got, want, "{why}: crate vs oracle");
        assert_eq!(got, expected, "{why}: expected");
        assert_eq!(
            probe.counts(),
            (fs_calls, render_calls),
            "{why}: consultation"
        );
        assert_eq!(
            oracle_probe.counts(),
            (fs_calls, render_calls),
            "{why}: oracle consultation"
        );
    }
    // An empty file on overlay refuses without rendering.
    let empty_path = path.with_extension("empty");
    std::fs::write(&empty_path, b"").unwrap();
    let empty = std::fs::File::open(&empty_path).unwrap();
    let probe = FakeProbe::new(true, false, Some(maps));
    let oracle_probe = FakeProbe::new(true, false, Some(maps));
    let mut budget = UnboundedProbeBudget;
    let mut oracle_budget = oracle::UnboundedProbeBudget;
    assert!(!opened_file_matches_maps(
        &empty,
        fd,
        maps,
        &mut budget,
        &probe
    ));
    assert!(!oracle::opened_file_matches_maps(
        &empty,
        to_oracle(fd),
        to_oracle(maps),
        &mut oracle_budget,
        &oracle_probe
    ));
    assert_eq!(probe.counts(), (1, 0));
    std::fs::remove_file(&path).ok();
    std::fs::remove_file(&empty_path).ok();
}

#[test]
fn fallback_matrix_matches_oracle() {
    let (path, file) = probe_tempfile("fallback");
    let fd = MapsFileKey::from_row(0, 41, 100);
    let rendered = MapsFileKey::from_row(0, 21, 100);
    // Each case: (overlay, btrfs, answer, expected detailed).
    let cases = [
        (
            false,
            false,
            Some(rendered),
            SelfMappedFallback::Agrees,
            "plain agrees",
        ),
        (
            true,
            false,
            Some(rendered),
            SelfMappedFallback::Split(rendered),
            "overlay split",
        ),
        (
            true,
            false,
            Some(fd),
            SelfMappedFallback::Agrees,
            "overlay same agrees",
        ),
        (
            true,
            false,
            None,
            SelfMappedFallback::Inconclusive,
            "overlay inconclusive",
        ),
        (
            false,
            true,
            Some(rendered),
            SelfMappedFallback::Split(rendered),
            "btrfs split",
        ),
    ];
    for (overlay, btrfs, answer, expected, why) in cases {
        let probe = FakeProbe::new(overlay, btrfs, answer);
        let oracle_probe = FakeProbe::new(overlay, btrfs, answer);
        let mut budget = UnboundedProbeBudget;
        let mut oracle_budget = oracle::UnboundedProbeBudget;
        let got = self_mapped_fallback_detailed(&file, fd, &mut budget, &probe);
        let want = oracle::self_mapped_fallback_detailed(
            &file,
            to_oracle(fd),
            &mut oracle_budget,
            &oracle_probe,
        );
        let want = match want {
            oracle::SelfMappedFallback::Split(key) => SelfMappedFallback::Split(
                MapsFileKey::from_row(key.device.major, key.device.minor, key.inode),
            ),
            oracle::SelfMappedFallback::Agrees => SelfMappedFallback::Agrees,
            oracle::SelfMappedFallback::Inconclusive => SelfMappedFallback::Inconclusive,
        };
        assert_eq!(got, want, "{why}: crate vs oracle");
        assert_eq!(got, expected, "{why}: expected");
        // The key-only form maps exactly the split, both sides.
        let probe = FakeProbe::new(overlay, btrfs, answer);
        let oracle_probe = FakeProbe::new(overlay, btrfs, answer);
        let mut budget = UnboundedProbeBudget;
        let mut oracle_budget = oracle::UnboundedProbeBudget;
        let expected_key = match expected {
            SelfMappedFallback::Split(key) => Some(key),
            _ => None,
        };
        assert_eq!(
            self_mapped_fallback_key(&file, fd, &mut budget, &probe),
            expected_key,
            "{why}: key form"
        );
        assert_eq!(
            oracle::self_mapped_fallback_key(
                &file,
                to_oracle(fd),
                &mut oracle_budget,
                &oracle_probe
            )
            .map(|key| (key.device.major, key.device.minor, key.inode)),
            expected_key.map(|key| (key.dev.major, key.dev.minor, key.ino)),
            "{why}: oracle key form"
        );
    }
    std::fs::remove_file(&path).ok();
}

#[test]
fn stat_failure_is_inconclusive_on_both_sides() {
    // A descriptor number far above any limit this process can open
    // (RLIMIT_NOFILE bounds fd allocation), so `metadata` and `fstatfs`
    // fail with EBADF deterministically and no concurrent test can
    // recycle the number (the earlier close-under-the-`File` shape could).
    // `ManuallyDrop` keeps the never-owned fd from being closed.
    use std::os::fd::FromRawFd as _;
    const NEVER_OPEN_FD: i32 = 900_000;
    // SAFETY: only an F_GETFD probe and the two failing stat calls read it;
    // the wrapper is never dropped.
    assert_eq!(
        unsafe { libc::fcntl(NEVER_OPEN_FD, libc::F_GETFD) },
        -1,
        "the chosen fd must not be open"
    );
    let file = std::mem::ManuallyDrop::new(unsafe { std::fs::File::from_raw_fd(NEVER_OPEN_FD) });
    let fd = MapsFileKey::from_row(0, 41, 100);
    let probe = FakeProbe::new(true, false, None);
    let oracle_probe = FakeProbe::new(true, false, None);
    let mut budget = UnboundedProbeBudget;
    let mut oracle_budget = oracle::UnboundedProbeBudget;
    assert_eq!(
        self_mapped_fallback_detailed(&file, fd, &mut budget, &probe),
        SelfMappedFallback::Inconclusive
    );
    assert_eq!(
        oracle::self_mapped_fallback_detailed(
            &file,
            to_oracle(fd),
            &mut oracle_budget,
            &oracle_probe
        ),
        oracle::SelfMappedFallback::Inconclusive
    );
}
