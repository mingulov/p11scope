
impl Drop for TmpfsMount {
    fn drop(&mut self) {
        let unmounted = std::process::Command::new("umount")
            .arg(&self.mount)
            .status()
            .is_ok_and(|status| status.success());
        if !unmounted {
            let _ = std::process::Command::new("umount")
                .arg("-l")
                .arg(&self.mount)
                .status();
        }
    }
}

/// Assert `/proc/self/mountinfo` shows `mount` with super-options containing
/// the whole comma-separated `token` (proving the test really mounted the
/// mode it claims, never a silent fallback).
fn assert_mount_token(mount: &std::path::Path, token: &str) {
    let table = std::fs::read_to_string("/proc/self/mountinfo").unwrap();
    let mount_str = mount.to_str().unwrap();
    let line = table
        .lines()
        .find(|line| line.split_ascii_whitespace().nth(4) == Some(mount_str))
        .unwrap_or_else(|| panic!("{mount_str} is not mounted:\n{table}"));
    let super_options = line.split_ascii_whitespace().next_back().unwrap();
    assert!(
        super_options.split(',').any(|t| t == token),
        "{mount_str} super-options {super_options:?} lack {token:?} (this cell needs a kernel \
         with CONFIG_TMPFS_INODE64 for the inode32/inode64 options)"
    );
}

/// Root mounting tmpfs with `inode32` and `inode64`: the `inode32` file
/// labels `tmpfs-inode32`, and a pin of it through another mount is refused
/// and named while the first one stays (never merged by its number, never
/// in the cache). The `inode64` control merges. Mount tokens are asserted
/// (no self-skip).
#[test]
#[ignore = "root mounting tmpfs inode32/inode64: labels, refusal, and control merge"]
fn privileged_tmpfs_inode32_refuses_while_inode64_merges() {
    use crate::discovery::identity::stat_names_the_bytes;
    use scopekit_identity::file::change::pin_of;
    use crate::discovery::scan::{CaptureWorkBudget, InspectedFileKey};
    use p11scope_manifest::identity::mapping_file_key;

    assert_eq!(
        unsafe { libc::geteuid() },
        0,
        "this cell mounts tmpfs and needs root"
    );
    let mnt32 = TmpfsMount::with_options("inode32,size=64M");
    let mnt64 = TmpfsMount::with_options("inode64,size=64M");
    assert_mount_token(&mnt32.mount, "inode32");
    assert_mount_token(&mnt64.mount, "inode64");

    let bytes = std::fs::read("/bin/true").unwrap();
    let path32 = mnt32.mount.join("lib.so");
    let path64 = mnt64.mount.join("lib.so");
    std::fs::write(&path32, &bytes).unwrap();
    std::fs::write(&path64, &bytes).unwrap();

    // The inode32 file labels tmpfs-inode32 and never counts as unique.
    let file32 = std::fs::File::open(&path32).unwrap();
    assert!(!stat_names_the_bytes(&file32));
    let mut budget = CaptureWorkBudget::default();
    let (pins32, skipped) = pin_file_via_self_view(&path32, &mut budget);
    assert!(skipped.is_empty(), "{skipped:?}");
    let id32 = pins32.pinned().next().unwrap().id;
    assert_eq!(
        pins32.nonunique_inode_filesystem(id32).unwrap(),
        Some("tmpfs-inode32")
    );
    // Never cached: the inspection is always read, never stored.
    let mapping = mapping_file_key(&file32).unwrap();
    let cache_key = InspectedFileKey::for_open_file(
        &file32,
        Device {
            major: mapping.device_major,
            minor: mapping.device_minor,
        },
        mapping.inode,
        pin_of(&file32).unwrap(),
    )
    .unwrap();
    assert_eq!(budget.inspected_file(&cache_key), None);
    // One path of one mount leads to one file at a time, and another file there
    // has another change time: that proves it without the number.
    let (pins32b, skipped) = pin_file_via_self_view(&path32, &mut budget);
    assert!(skipped.is_empty(), "{skipped:?}");
    let mut combined = pins32;
    let skipped = combined.absorb(pins32b);
    assert!(skipped.is_empty(), "{skipped:?}");
    // Through another mount only the number, the times and the bytes agree, as
    // they can for two files: the first pin stays, and the other one is refused.
    let again = mnt32.mounted_again();
    let (elsewhere, skipped) = pin_file_via_self_view(&again.mount.join("lib.so"), &mut budget);
    assert!(skipped.is_empty(), "{skipped:?}");
    let skipped = combined.absorb(elsewhere);
    let kept: Vec<_> = combined.pinned().map(|it| it.id).collect();
    assert_eq!(kept, [id32]);
    let reasons: Vec<_> = skipped.iter().map(|row| row.reason.as_str()).collect();
    assert_eq!(reasons, [p11scope_providers::FileRefusal::NotProven.text()]);

    // The inode64 control merges.
    let file64 = std::fs::File::open(&path64).unwrap();
    assert!(stat_names_the_bytes(&file64));
    let mut budget = CaptureWorkBudget::default();
    let (mut first, skipped) = pin_file_via_self_view(&path64, &mut budget);
    assert!(skipped.is_empty(), "{skipped:?}");
    let (second, skipped) = pin_file_via_self_view(&path64, &mut budget);
    assert!(skipped.is_empty(), "{skipped:?}");
    let skipped = first.absorb(second);
    assert!(skipped.is_empty(), "{skipped:?}");
    assert_eq!(first.pinned().count(), 1);
    // Positive twin of the inode32 never-cached assertion: a unique
    // file's inspection IS stored and reused.
    let mapping64 = mapping_file_key(&file64).unwrap();
    let key64 = InspectedFileKey::for_open_file(
        &file64,
        Device {
            major: mapping64.device_major,
            minor: mapping64.device_minor,
        },
        mapping64.inode,
        pin_of(&file64).unwrap(),
    )
    .unwrap();
    assert!(
        budget.inspected_file(&key64).is_some(),
        "the inode64 control's inspection must be cached"
    );
}

/// A private ext4 filesystem on a loop device under a temporary directory,
/// unmounted (lazily if busy) and deleted on drop.
struct Ext4Loop {
    _dir: tempfile::TempDir,
    mount: std::path::PathBuf,
}

impl Ext4Loop {
    fn new() -> Self {
        let run = |program: &str, args: &[&std::ffi::OsStr]| {
            let status = std::process::Command::new(program)
                .args(args)
                .status()
                .unwrap_or_else(|error| panic!("{program} is required: {error}"));
            assert!(status.success(), "{program} {args:?}: {status}");
        };
        let dir = tempfile::tempdir().unwrap();
        let image = dir.path().join("ext4.img");
        std::fs::File::create(&image)
            .unwrap()
            .set_len(64 << 20)
            .unwrap();
        let mount = dir.path().join("mnt");
        std::fs::create_dir(&mount).unwrap();
        run(
            "mkfs.ext4",
            &["-q".as_ref(), "-F".as_ref(), image.as_os_str()],
        );
        run(
            "mount",
            &[
                "-o".as_ref(),
                "loop".as_ref(),
                image.as_os_str(),
                mount.as_os_str(),
            ],
        );
        Self { _dir: dir, mount }
    }
}

impl Drop for Ext4Loop {
    fn drop(&mut self) {
        let unmounted = std::process::Command::new("umount")
            .arg(&self.mount)
            .status()
            .is_ok_and(|status| status.success());
        if !unmounted {
            let _ = std::process::Command::new("umount")
                .arg("-l")
                .arg(&self.mount)
                .status();
        }
    }
}

/// R-C56-1 (review H1), root with a loop-mounted ext4: a caller maps a
/// file whose maps key is its identity (ext4); after the sweep read it
/// unmaps the file, the file is freed, and ext4 gives its inode number to
/// another file at once — the key the stale sweep line carries now names
/// a file the caller never mapped. With an index binding that key (as a
/// deep scan pinning the new file would), the confirmation re-reads maps
/// inside the pin and attributes nothing. A cross-pass cache that let the
/// sweep line stand in for that re-read attributed the caller.
#[test]
#[ignore = "root: mounts a loop ext4 image (mkfs.ext4, mount, umount)"]
fn privileged_an_unmapped_file_whose_inode_is_reused_is_never_attributed_on_ext4() {
    use std::os::unix::fs::MetadataExt as _;
    let ext4 = Ext4Loop::new();
    let path = ext4.mount.join("libprobe.so");
    std::fs::write(&path, vec![0xa5u8; 8192]).unwrap();
    let f1 = std::fs::metadata(&path).unwrap();
    let child = SwapChild::spawn(&path);
    let range = (child.address, child.address + 4096);
    let sweep = child.maps();
    let line = sweep
        .iter()
        .find(|entry| (entry.start, entry.end) == range)
        .expect("the child's mapping")
        .clone();
    assert_eq!(line.inode, f1.ino());
    let key_k = ObjectKey::of(&line);
    let index = index_binding(
        key_k,
        StatFileId::from_word(libc::makedev(key_k.device.major as u32, key_k.device.minor as u32), key_k.inode, None),
        Some(0xef53),
    );
    assert!(
        !index.map_files_keys().contains(&key_k),
        "an identity key: no per-range proof"
    );

    // After the sweep read: the path is replaced (F2), the child maps it
    // again (freeing F1), and a new file F3 takes F1's inode number.
    std::fs::remove_file(&path).unwrap();
    std::fs::write(&path, vec![0x5au8; 8192]).unwrap();
    child.remap();
    let f3_path = ext4.mount.join("libother.so");
    std::fs::write(&f3_path, vec![0x33u8; 8192]).unwrap();
    assert_eq!(
        std::fs::metadata(&f3_path).unwrap().ino(),
        f1.ino(),
        "ext4 reused the freed inode number"
    );
    assert!(
        !child
            .maps()
            .iter()
            .any(|entry| ObjectKey::of(entry) == key_k),
        "the child no longer maps key K"
    );

    let attribution = attribute_child(&child, sweep, &index);
    assert_eq!(attribution.probed, 1, "the stale match was confirmed");
    assert!(
        attribution.members.is_empty(),
        "attributed to a file it never mapped: {:?}",
        attribution.members
    );
    drop(child);
}

/// A held `map_files` directory is the given process's, never the
/// observer's own (unprivileged: the directory's procfs inode; as root
/// also the followed identity of the child's mapping).
#[test]
fn a_held_map_files_directory_is_the_given_processes() {
    use std::os::unix::fs::MetadataExt as _;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("libchild.so");
    std::fs::write(&path, vec![0x11u8; 8192]).unwrap();
    let child = SwapChild::spawn(&path);
    let held = MapFilesDir::open(child.pid as u32).expect("the child's map_files opens");
    let ino = held.directory_metadata().unwrap().ino();
    let by_path = std::fs::metadata(format!("/proc/{}/map_files", child.pid)).unwrap();
    let own = std::fs::metadata("/proc/self/map_files").unwrap();
    assert_eq!(ino, by_path.ino(), "the child's directory");
    assert_ne!(ino, own.ino(), "never the observer's own");
    let range = (child.address, child.address + 4096);
    match (
        held.identity(range.0, range.1),
        scopekit_identity::file::map_files::map_files_identity(child.pid as u32, range.0, range.1),
    ) {
        (Ok(by_dir), Ok(by_path)) => {
            assert_eq!(by_dir, by_path);
            assert_eq!(by_dir.ino, std::fs::metadata(&path).unwrap().ino());
        }
        (Err(by_dir), Err(by_path)) => assert_eq!(by_dir.raw_os_error(), by_path.raw_os_error()),
        (by_dir, by_path) => panic!("the two reads disagree: {by_dir:?} vs {by_path:?}"),
    }
    // Every range of the child (plus one that is not a mapping), read on
    // the proof-stat pool and on one thread through the production
    // source: the same results in the same order (EPERM unprivileged).
    let mut ranges: Vec<(u64, u64)> = child
        .maps()
        .iter()
        .map(|entry| (entry.start, entry.end))
        .collect();
    ranges.push((range.0, range.1 + 4096));
    let source = Arc::new(HeldMapFiles {
        dir: Some(held),
        lease: None,
        closed: DropFence::default(),
        observer: None,
    });
    let serial: Vec<_> = ranges.iter().map(|&(s, e)| source.stat(s, e)).collect();
    for threads in 1..=MAX_PROOF_STAT_THREADS {
        ProofStatPool::scoped(threads, |pool| {
            assert_eq!(
                crate::discovery::proof_stats::stat_batch(pool, source.clone(), &ranges),
                serial,
                "threads {threads}"
            );
        });
    }
}

/// `ENOENT` (no mapping, or no process, at the range now) is
/// [`RANGE_NOT_MAPPED`]; a missing privilege never is.
#[test]
fn only_enoent_reads_as_a_range_no_longer_mapped() {
    assert_eq!(
        map_files_error(std::io::Error::from_raw_os_error(libc::ENOENT)),
        RANGE_NOT_MAPPED
    );
    for errno in [libc::EPERM, libc::EACCES, libc::ESRCH] {
        assert_ne!(
            map_files_error(std::io::Error::from_raw_os_error(errno)),
            RANGE_NOT_MAPPED
        );
    }
    // The production probe on a process that has exited.
    let mut io = OsConfirmIo::default();
    let gone = {
        let mut child = std::process::Command::new("true").spawn().unwrap();
        let pid = child.id();
        child.wait().unwrap();
        pid
    };
    assert_eq!(
        io.mapped_file(gone, 0x1000, 0x2000),
        Err(RANGE_NOT_MAPPED.to_string())
    );
}

/// Review L4: an examined range that is no longer one mapping when an
/// unmatched process's ranges are statted (unloaded, remapped or exited
/// since the sweep) is never counted unexamined: the pid is confirmed,
/// and its re-read decides — an unloaded key is simply gone.
#[test]
fn a_range_unmapped_after_the_sweep_is_confirmed_never_counted_unexamined() {
    let checks = Checks::default();
    let index = provider_index(&checks);
    let sweep = vec![(10_000, provider_caller()), (20_001, idle(None))];
    // A6: libc's text, its one proved range (the `r--` header is not read).
    let libc_range = (0x2000_1000, 0x2000_2000);

    // Unloaded since the sweep: the re-read no longer maps libc.
    let mut probe = Probe::over(&sweep);
    probe.mapped.insert(
        20_001,
        MappedIdentities::from([(libc_range, RangeProof::NotMapped)]),
    );
    probe.snapshots.insert(20_001, Vec::new());
    let attribution = run(&sweep, &BTreeSet::from([10_000]), &index, &mut probe);
    assert_eq!(probe.calls, vec![20_001], "escalated to a confirmation");
    assert!(
        attribution.unexamined.is_empty(),
        "{:?}",
        attribution.unexamined
    );
    assert!(attribution.losses.is_empty(), "{:?}", attribution.losses);

    // Exited since the sweep: an exit, never a loss or a coverage gap.
    let mut probe = Probe::over(&sweep);
    probe.mapped.insert(
        20_001,
        MappedIdentities::from([(libc_range, RangeProof::NotMapped)]),
    );
    probe.overrides.insert(20_001, Confirmation::Exited);
    let attribution = run(&sweep, &BTreeSet::from([10_000]), &index, &mut probe);
    assert_eq!(attribution.exited, BTreeSet::from([20_001]));
    assert!(
        attribution.unexamined.is_empty(),
        "{:?}",
        attribution.unexamined
    );

    // A privilege refusal is not a stale range: no confirmation, and the
    // unproven key stays unexamined, as before.
    let mut probe = Probe::over(&sweep);
    probe.denied.insert(20_001);
    let attribution = run(&sweep, &BTreeSet::from([10_000]), &index, &mut probe);
    assert!(probe.calls.is_empty());
    assert_eq!(attribution.unexamined, BTreeMap::from([(20_001, 1)]));
}

/// Review L4, inside the pin: a confirmed range (matched or examined) that
/// is no longer one mapping when its `map_files` entry is read is a
/// `mapping_changed` loss, never `map_files_unavailable` (which says the
/// privilege is missing) and never an unexamined key.
#[test]
fn a_range_gone_inside_the_pin_is_a_mapping_changed_loss() {
    let checks = Checks::default();
    let index = provider_index(&checks);
    let sweep = vec![(10_000, provider_caller()), (10_001, provider_caller())];
    // A6: the provider's and libc's text, their proved ranges.
    for range in [(0x1000_1000, 0x1000_2000), (0x2000_1000, 0x2000_2000)] {
        let mut probe = Probe::over(&sweep);
        probe.mapped.insert(
            10_001,
            MappedIdentities::from([(range, RangeProof::NotMapped)]),
        );
        let attribution = run(&sweep, &BTreeSet::from([10_000]), &index, &mut probe);
        assert_eq!(
            attribution.losses,
            BTreeMap::from([(AttributionLoss::MappingChanged, 1)]),
            "{range:x?}"
        );
        assert!(attribution.unexamined.is_empty(), "{range:x?}");
    }
    // A6: the same fault on the non-executable headers is never read.
    let mut probe = Probe::over(&sweep);
    probe.mapped.insert(
        10_001,
        MappedIdentities::from([
            ((0x1000_0000, 0x1000_1000), RangeProof::NotMapped),
            ((0x2000_0000, 0x2000_1000), RangeProof::NotMapped),
        ]),
    );
    let attribution = run(&sweep, &BTreeSet::from([10_000]), &index, &mut probe);
    assert!(attribution.losses.is_empty(), "{:?}", attribution.losses);
    let pids: Vec<u32> = attribution.members.iter().map(|m| m.pid).collect();
    assert_eq!(pids, vec![10_001]);
}

// ---- C5.6 owner ruling: proof stats on a bounded pool ----

/// A deterministic stat seam for one process: each range reads its
/// entry's `vm_file`, unless scripted as a fault (a stale range, a
/// refusal, or another file).
struct SeamStat {
    files: BTreeMap<(u64, u64), StatFileId>,
    faults: BTreeMap<(u64, u64), Result<StatFileId, String>>,
}

impl SeamStat {
    fn over(
        entries: &[MapEntry],
        faults: BTreeMap<(u64, u64), Result<StatFileId, String>>,
    ) -> Arc<Self> {
        Arc::new(Self {
            files: entries
                .iter()
                .map(|entry| ((entry.start, entry.end), vm_file(entry.inode)))
                .collect(),
            faults,
        })
    }
}

impl RangeStat for SeamStat {
    fn stat(&self, start: u64, end: u64) -> Result<StatFileId, String> {
        // Jitter, so workers finish out of order.
        if (start >> 12).is_multiple_of(3) {
            std::thread::yield_now();
        }
        if let Some(fault) = self.faults.get(&(start, end)) {
            return fault.clone();
        }
        self.files
            .get(&(start, end))
            .copied()
            .ok_or_else(|| RANGE_NOT_MAPPED.to_string())
    }
}

/// Scripted confirmation reads whose proof reads go through the pool (or
/// one thread) over a [`SeamStat`].
struct PoolIo<'p> {
    base: Io,
    pool: Option<&'p ProofStatPool>,
    source: Arc<SeamStat>,
}

impl ConfirmIo for PoolIo<'_> {
    type Pin = u64;

    fn mapped_file(&mut self, _: u32, start: u64, end: u64) -> Result<StatFileId, String> {
        self.source.stat(start, end)
    }

    fn mapped_files(&mut self, _: u32, ranges: &[(u64, u64)]) -> Vec<Result<StatFileId, String>> {
        crate::discovery::proof_stats::stat_batch(self.pool, self.source.clone(), ranges)
    }

    fn open(&mut self, pid: u32) -> Result<u64, String> {
        self.base.open(pid)
    }

    fn start_time(&self, pin: &u64) -> Option<u64> {
        self.base.start_time(pin)
    }

    fn still_the_same(&self, pin: &u64) -> bool {
        self.base.still_the_same(pin)
    }

    fn exe(&self, pid: u32) -> Option<ExeIdentity> {
        self.base.exe(pid)
    }

    fn maps(&mut self, pid: u32, budget: &mut CaptureWorkBudget) -> Result<Vec<MapEntry>, String> {
        self.base.maps(pid, budget)
    }

    fn gone(&self, pid: u32) -> bool {
        self.base.gone(pid)
    }
}

/// Enough wide libs that the proof batches of both `wide(true)` (130
/// executable ranges of 260 entries) and `wide(false)` (129 of 258) reach
/// the pool: the pooled-equivalence tests below are vacuous unless the pool
/// engages. A6: only executable ranges are proved, so this doubled from 64
/// (whose 66 and 65 proof ranges now stay under `MIN_PARALLEL_BATCH`).
const WIDE_LIBS: u64 = 128;

/// The executable (proved) ranges of `entries`, in maps order.
fn exec_ranges(entries: &[MapEntry]) -> Vec<(u64, u64)> {
    entries
        .iter()
        .filter(|entry| entry.permissions[2] == b'x')
        .map(|entry| (entry.start, entry.end))
        .collect()
}

/// A caller (or, without the provider, an idle process) mapping enough
/// candidate ranges for its proof batch to reach the pool.
fn wide(provider: bool) -> Vec<MapEntry> {
    let mut entries = if provider {
        provider_caller()
    } else {
        idle(None)
    };
    for lib in 0..WIDE_LIBS {
        entries.extend(object(
            0x3000_0000 + lib * 0x10_0000,
            8_000 + lib,
            &format!("/usr/lib/libw{lib}.so"),
        ));
    }
    assert!(exec_ranges(&entries).len() >= MIN_PARALLEL_BATCH);
    entries
}

/// Faults by range for one pid, a deterministic function of the pid, on
/// the proved (executable) ranges: a stale provider text range, a refused
/// one, another file at it (an identity mismatch), a refused libc text
/// range, another file at a wide lib's text range (an examined key that is
/// then unexamined). On a pid with several, the first listed wins. A6
/// moved the libc refusal and the mismatch from the `r--` headers (no
/// longer read) to the text ranges; the header faults stay, so they also
/// show a non-executable range is never read.
fn faults_of(pid: u32) -> BTreeMap<(u64, u64), Result<StatFileId, String>> {
    let mut faults = BTreeMap::new();
    let text = (0x1000_1000, 0x1000_2000);
    let refused = || Err("Operation not permitted (os error 1)".to_string());
    if pid.is_multiple_of(7) {
        faults.insert(text, Err(RANGE_NOT_MAPPED.to_string()));
    }
    if pid.is_multiple_of(11) {
        faults.entry(text).or_insert_with(refused);
    }
    if pid.is_multiple_of(13) {
        faults.entry(text).or_insert(Ok(vm_file(9_999)));
        faults.insert((0x1000_0000, 0x1000_1000), Ok(vm_file(9_999)));
    }
    if pid.is_multiple_of(19) {
        faults.insert((0x2000_1000, 0x2000_2000), refused());
        faults.insert((0x2000_0000, 0x2000_1000), refused());
    }
    if pid.is_multiple_of(17) {
        faults.insert((0x3010_1000, 0x3010_2000), Ok(vm_file(9_998)));
    }
    faults
}

/// One confirmation and one unpinned batch through the production
/// `confirm_with` and `stat_unpinned`, on any pool: the same results, the
/// same losses with the same causes, and a work ceiling that stops at the
/// same range — for every pool size, 1 (no workers) included.
#[test]
fn the_pool_confirms_and_stats_exactly_like_one_thread() {
    let entries = wide(true);
    let prove: BTreeSet<ObjectKey> = entries.iter().map(ObjectKey::of).collect();
    // What attribution hands the unpinned path: executable ranges only.
    let ranges = exec_ranges(&entries);
    let run = |pool: Option<&ProofStatPool>, ceiling: u64| {
        let source = SeamStat::over(&entries, faults_of(7 * 11 * 13));
        let mut io = PoolIo {
            base: Io {
                maps: Ok(entries.clone()),
                ..Io::healthy()
            },
            pool,
            source,
        };
        let confirmed = confirm_with(
            &mut io,
            10_001,
            &prove,
            &mut CaptureWorkBudget::with_work_ceiling(ceiling),
        );
        let unpinned = stat_unpinned(
            &mut io,
            10_001,
            &ranges,
            &mut CaptureWorkBudget::with_work_ceiling(ceiling),
        );
        (confirmed, unpinned)
    };
    // A6: a confirmation charges one unit per executable range only.
    let full = ranges.len() as u64;
    assert_eq!(full, 130);
    for ceiling in [0, 1, 5, 9, 15, full - 1, full, 1_000] {
        let serial = run(None, ceiling);
        if ceiling >= full {
            assert!(matches!(serial.0, Confirmation::Confirmed(_)));
        } else {
            assert!(matches!(
                serial.0,
                Confirmation::Lost(AttributionLoss::Budget, _)
            ));
        }
        assert_eq!(serial.1.len() as u64, ceiling.min(full));
        for threads in 1..=MAX_PROOF_STAT_THREADS {
            ProofStatPool::scoped(threads, |pool| {
                assert_eq!(
                    run(pool, ceiling),
                    serial,
                    "threads {threads} ceiling {ceiling}"
                );
            });
        }
    }
}

/// The production probe's shape over the seam: confirmations through
/// `confirm_with`, unpinned batches through `stat_unpinned`.
struct PooledProbe<'p> {
    pool: Option<&'p ProofStatPool>,
    snapshots: HashMap<u32, Vec<MapEntry>>,
}

impl PooledProbe<'_> {
    fn io(&self, pid: u32) -> PoolIo<'_> {
        let entries = self.snapshots.get(&pid).cloned().unwrap_or_default();
        PoolIo {
            source: SeamStat::over(&entries, faults_of(pid)),
            base: Io {
                maps: Ok(entries),
                ..Io::healthy()
            },
            pool: self.pool,
        }
    }
}

impl MemberProbe for PooledProbe<'_> {
    fn confirm(
        &mut self,
        pid: u32,
        prove: &BTreeSet<ObjectKey>,
        budget: &mut CaptureWorkBudget,
    ) -> Confirmation {
        confirm_with(&mut self.io(pid), pid, prove, budget)
    }

    fn stat_ranges(
        &mut self,
        pid: u32,
        ranges: &[(u64, u64)],
        budget: &mut CaptureWorkBudget,
    ) -> MappedIdentities {
        stat_unpinned(&mut self.io(pid), pid, ranges, budget)
    }
}

/// Over the 448 shape with faults spread across pids (stale ranges that
/// escalate or become `mapping_changed`, refusals, identity mismatches),
/// and a shared work ceiling that runs out part-way: every pool size
/// attributes exactly what one thread does.
#[test]
fn a_pooled_pass_attributes_exactly_like_a_serial_one() {
    let mut sweep: Vec<(u32, Vec<MapEntry>)> = (0..300)
        .map(|offset| (10_000 + offset, wide(true)))
        .collect();
    sweep.extend((0..148).map(|offset| (20_000 + offset, wide(false))));
    let selected = BTreeSet::from([10_000, 20_000]);
    let checks = Checks::default();
    let rep = wide(true);
    let index = KnownKeyIndex::build(
        [(key(PROVIDER), Some(OBJECT))],
        &BTreeMap::from([(key(PROVIDER), OBJECT)]),
        examined_of(&rep),
        &checks,
    )
    .0;
    let pass = |pool: Option<&ProofStatPool>, ceiling: u64| {
        let mut probe = PooledProbe {
            pool,
            snapshots: sweep.iter().cloned().collect(),
        };
        attribute_unselected(
            &sweep,
            &BTreeSet::new(),
            &selected,
            &index,
            &mut probe,
            &mut CaptureWorkBudget::with_work_ceiling(ceiling),
        )
    };
    for ceiling in [3_000, u64::MAX] {
        let serial = pass(None, ceiling);
        assert!(!serial.unexamined.is_empty());
        assert!(serial.losses.contains_key(&AttributionLoss::MappingChanged));
        assert!(
            serial
                .losses
                .contains_key(&AttributionLoss::IdentityMismatch)
        );
        assert!(
            serial
                .losses
                .contains_key(&AttributionLoss::MapFilesUnavailable)
        );
        if ceiling != u64::MAX {
            assert!(serial.losses.contains_key(&AttributionLoss::Budget));
        }
        for threads in 1..=MAX_PROOF_STAT_THREADS {
            ProofStatPool::scoped(threads, |pool| {
                assert_eq!(
                    pass(pool, ceiling),
                    serial,
                    "threads {threads} ceiling {ceiling}"
                );
            });
        }
    }
}

// ---- A6 (owner ruling 2026-10-05): exec-only proof ranges ----

/// One object's five loader mappings, as a typical shared library maps
/// them: the `r--` header, the `r-x` text, `r--` rodata, the `r--` RELRO
/// and the `rw-` data. Only the text is executable.
fn lib5(base: u64, inode: u64, path: &str) -> Vec<MapEntry> {
    [b"r--p", b"r-xp", b"r--p", b"r--p", b"rw-p"]
        .iter()
        .enumerate()
        .map(|(index, perms)| {
            let offset = index as u64 * 0x1000;
            let mut entry = mapping(base + offset, perms, inode, path);
            entry.file_offset = offset;
            entry
        })
        .collect()
}

/// [`lib5`] without its text: what a process that maps the file without
/// executing it (a scanner `mmap`-ing it read-only) shows.
fn data_only(base: u64, inode: u64, path: &str) -> Vec<MapEntry> {
    lib5(base, inode, path)
        .into_iter()
        .filter(|entry| entry.permissions[2] != b'x')
        .collect()
}

const PROVIDER_PATH: &str = "/usr/lib/softhsm/libsofthsm2.so";
const PROVIDER_TEXT: (u64, u64) = (0x1000_1000, 0x1000_2000);
const LIBC_TEXT: (u64, u64) = (0x2000_1000, 0x2000_2000);

/// A `dlopen` caller of the provider: provider and libc, five ranges each.
fn caller5() -> Vec<MapEntry> {
    let mut entries = lib5(0x1000_0000, PROVIDER, PROVIDER_PATH);
    entries.extend(lib5(0x2000_0000, LIBC, "/usr/lib/libc.so.6"));
    entries
}

/// Production confirmation reads (`confirm_with`, `stat_unpinned`) over a
/// scripted snapshot, recording every `map_files` read. A range reads its
/// entry's default `vm_file` unless `faults` scripts it.
struct CountingIo<'r> {
    base: Io,
    pid: u32,
    entries: Vec<MapEntry>,
    faults: MappedIdentities,
    reads: &'r RefCell<Vec<(u32, (u64, u64))>>,
}

impl ConfirmIo for CountingIo<'_> {
    type Pin = u64;

    fn mapped_file(&mut self, pid: u32, start: u64, end: u64) -> Result<StatFileId, String> {
        self.reads.borrow_mut().push((pid, (start, end)));
        if let Some(fault) = self.faults.get(&(start, end)) {
            return match fault {
                RangeProof::MapFiles(identity) => Ok(*identity),
                RangeProof::NotMapped => Err(RANGE_NOT_MAPPED.into()),
                RangeProof::Unavailable(error) => Err(error.clone()),
                _ => panic!("the OS seam emits no kernel evidence"),
            };
        }
        self.entries
            .iter()
            .find(|entry| (entry.start, entry.end) == (start, end))
            .map(|entry| vm_file(entry.inode))
            .ok_or_else(|| RANGE_NOT_MAPPED.to_string())
    }

    fn open(&mut self, _: u32) -> Result<u64, String> {
        Ok(u64::from(self.pid))
    }

    fn start_time(&self, _: &u64) -> Option<u64> {
        Some(5_000 + u64::from(self.pid))
    }

    fn still_the_same(&self, pin: &u64) -> bool {
        self.base.still_the_same(pin)
    }

    fn exe(&self, pid: u32) -> Option<ExeIdentity> {
        self.base.exe(pid)
    }

    fn maps(&mut self, _: u32, _: &mut CaptureWorkBudget) -> Result<Vec<MapEntry>, String> {
        Ok(self.entries.clone())
    }

    fn gone(&self, pid: u32) -> bool {
        self.base.gone(pid)
    }
}

/// The production probe's shape over [`CountingIo`].
struct CountingProbe {
    snapshots: HashMap<u32, Vec<MapEntry>>,
    faults: HashMap<u32, MappedIdentities>,
    reads: RefCell<Vec<(u32, (u64, u64))>>,
}

impl CountingProbe {
    fn over(sweep: &[(u32, Vec<MapEntry>)]) -> Self {
        Self {
            snapshots: sweep.iter().cloned().collect(),
            faults: HashMap::new(),
            reads: RefCell::new(Vec::new()),
        }
    }

    fn io(&self, pid: u32) -> CountingIo<'_> {
        CountingIo {
            base: Io::healthy(),
            pid,
            entries: self.snapshots.get(&pid).cloned().unwrap_or_default(),
            faults: self.faults.get(&pid).cloned().unwrap_or_default(),
            reads: &self.reads,
        }
    }

    fn reads_of(&self, pid: u32) -> Vec<(u64, u64)> {
        self.reads
            .borrow()
            .iter()
            .filter(|(read, _)| *read == pid)
            .map(|(_, range)| *range)
            .collect()
    }
}

impl MemberProbe for CountingProbe {
    fn confirm(
        &mut self,
        pid: u32,
        prove: &BTreeSet<ObjectKey>,
        budget: &mut CaptureWorkBudget,
    ) -> Confirmation {
        confirm_with(&mut self.io(pid), pid, prove, budget)
    }

    fn stat_ranges(
        &mut self,
        pid: u32,
        ranges: &[(u64, u64)],
        budget: &mut CaptureWorkBudget,
    ) -> MappedIdentities {
        stat_unpinned(&mut self.io(pid), pid, ranges, budget)
    }
}
