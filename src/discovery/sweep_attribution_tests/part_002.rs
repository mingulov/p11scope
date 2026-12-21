
/// btrfs: maps renders one device for every subvolume and inode numbers
/// repeat across subvolumes, so another subvolume's file can carry the
/// provider's exact maps key. Its `vm_file` is another file: never a match.
#[test]
fn a_colliding_maps_key_naming_another_file_is_an_identity_mismatch() {
    let checks = Checks::default();
    let index = provider_index(&checks);
    let sweep = vec![(10_001, provider_caller()), (10_002, provider_caller())];
    let mut probe = Probe::over(&sweep);
    // Same maps key (8:1, PROVIDER); another subvolume's file.
    let other_subvolume = FileIdentity {
        dev: 47,
        ino: PROVIDER,
    };
    probe.mapped.insert(
        10_001,
        ranges_reading(&provider_caller(), PROVIDER, other_subvolume),
    );
    let attribution = run(&sweep, &BTreeSet::new(), &index, &mut probe);
    let pids: Vec<u32> = attribution.members.iter().map(|m| m.pid).collect();
    assert_eq!(pids, vec![10_002], "only the real caller is attributed");
    assert_eq!(
        attribution.losses,
        BTreeMap::from([(AttributionLoss::IdentityMismatch, 1)])
    );
    let (loss, detail) = &attribution.member_losses[&10_001];
    assert_eq!(*loss, AttributionLoss::IdentityMismatch);
    assert!(detail.contains("maps key collision"), "{detail}");
}

/// One range of the group being another file is enough to refuse: the
/// whole group shares one key, so every range must be the held file.
#[test]
fn every_range_of_a_matched_group_must_be_the_held_file() {
    let checks = Checks::default();
    let index = provider_index(&checks);
    let sweep = vec![(10_001, provider_caller())];
    let mut probe = Probe::over(&sweep);
    let text = provider_caller()
        .into_iter()
        .find(|entry| entry.inode == PROVIDER && entry.permissions[2] == b'x')
        .unwrap();
    probe.mapped.insert(
        10_001,
        MappedIdentities::from([(
            (text.start, text.end),
            RangeProof::MapFiles(FileIdentity {
                dev: 47,
                ino: PROVIDER,
            }),
        )]),
    );
    let attribution = run(&sweep, &BTreeSet::new(), &index, &mut probe);
    assert!(attribution.members.is_empty());
    assert_eq!(
        attribution.losses,
        BTreeMap::from([(AttributionLoss::IdentityMismatch, 1)])
    );
}

/// Pre-6.8 overlayfs installs the BACKING file in the VMA: the target's
/// `map_files` names the backing file (here 0:21 inode 712355) while an fd
/// opened through the overlay path would `fstat` as the overlay file
/// (0:43). The pinned side is the held fd's own self-mapping, which the
/// same kernel path also backs with the backing file — like for like, so
/// the healthy container caller is attributed. `fstat` is never consulted.
#[test]
fn a_pre_6_8_overlay_caller_matches_the_self_mapped_backing_file() {
    let backing = FileIdentity {
        dev: 0x15,
        ino: 712_355,
    };
    let checks = Checks {
        identities: BTreeMap::from([(OBJECT, Ok(backing))]),
        ..Checks::default()
    };
    let index = provider_index(&checks);
    let sweep = vec![(10_001, provider_caller())];
    let mut probe = Probe::over(&sweep);
    probe.mapped.insert(
        10_001,
        ranges_reading(&provider_caller(), PROVIDER, backing),
    );
    let attribution = run(&sweep, &BTreeSet::new(), &index, &mut probe);
    let pids: Vec<u32> = attribution.members.iter().map(|m| m.pid).collect();
    assert_eq!(pids, vec![10_001]);
    assert!(attribution.losses.is_empty(), "{:?}", attribution.losses);
}

/// Without `CAP_SYS_ADMIN`/`CAP_CHECKPOINT_RESTORE` nothing is proven:
/// an unreadable target range, or an unreadable held self-mapping, is a
/// named `map_files_unavailable` loss — never a match by key alone.
#[test]
fn unreadable_map_files_fail_closed_on_either_side() {
    let checks = Checks::default();
    let index = provider_index(&checks);
    let sweep = vec![(10_001, provider_caller()), (10_002, provider_caller())];
    let mut probe = Probe::over(&sweep);
    probe.denied.insert(10_001);
    let attribution = run(&sweep, &BTreeSet::new(), &index, &mut probe);
    let pids: Vec<u32> = attribution.members.iter().map(|m| m.pid).collect();
    assert_eq!(pids, vec![10_002]);
    assert_eq!(
        attribution.losses,
        BTreeMap::from([(AttributionLoss::MapFilesUnavailable, 1)])
    );

    let unreadable = Checks {
        identities: BTreeMap::from([(OBJECT, Err("Operation not permitted".into()))]),
        ..Checks::default()
    };
    let index = provider_index(&unreadable);
    assert_eq!(
        index.classify(key(PROVIDER)),
        KeyClass::Ineligible(AttributionLoss::MapFilesUnavailable)
    );
    let mut probe = Probe::over(&sweep);
    let attribution = run(&sweep, &BTreeSet::new(), &index, &mut probe);
    assert!(attribution.members.is_empty());
    assert_eq!(
        attribution.losses,
        BTreeMap::from([(AttributionLoss::MapFilesUnavailable, 2)])
    );
    assert_eq!(probe.calls, Vec::<u32>::new(), "nothing to confirm");
}

/// An examined key counts as examined in another process only when every
/// one of its ranges is a file a deep scan examined under that key.
#[test]
fn an_examined_key_counts_only_when_its_ranges_are_an_examined_file() {
    let checks = Checks::default();
    let index = provider_index(&checks);
    let sweep = vec![
        (20_001, idle(None)),
        (20_002, idle(None)),
        (20_003, idle(None)),
    ];
    let mut probe = Probe::over(&sweep);
    // 20_002: another subvolume's file under libc's key; 20_003: no
    // privilege. 20_001 reads the examined libc file.
    probe.mapped.insert(
        20_002,
        ranges_reading(&idle(None), LIBC, FileIdentity { dev: 47, ino: LIBC }),
    );
    probe.denied.insert(20_003);
    let attribution = run(&sweep, &BTreeSet::new(), &index, &mut probe);
    assert_eq!(
        attribution.unexamined,
        BTreeMap::from([(20_002, 1), (20_003, 1)])
    );
    assert_eq!(attribution.unexamined_keys(), 1);
    assert!(attribution.losses.is_empty(), "unexamined is not a loss");
    assert_eq!(
        probe.calls,
        Vec::<u32>::new(),
        "no pin for examined-only proofs"
    );
    assert_eq!(probe.stat_calls, vec![20_001, 20_002, 20_003]);
}

/// The confirmation reads `map_files` only for the requested keys, inside
/// the pin: a generation change after those reads still loses the member.
/// A6: only the requested keys' executable ranges are read (the provider's
/// text; its `r--` header is never statted).
#[test]
fn the_confirmation_reads_map_files_for_requested_keys_inside_the_pin() {
    let provider_ranges: Vec<(u64, u64)> = provider_caller()
        .iter()
        .filter(|entry| entry.inode == PROVIDER && entry.permissions[2] == b'x')
        .map(|entry| (entry.start, entry.end))
        .collect();
    assert_eq!(provider_ranges, vec![(0x1000_1000, 0x1000_2000)]);
    let mut io = Io::healthy();
    for (start, _) in &provider_ranges {
        io.mapped.insert(*start, Ok(vm_file(PROVIDER)));
    }
    let prove = BTreeSet::from([key(PROVIDER)]);
    let Confirmation::Confirmed(read) =
        confirm_with(&mut io, 10_001, &prove, &mut CaptureWorkBudget::default())
    else {
        panic!("a healthy confirmation");
    };
    let read_ranges: Vec<(u64, u64)> = read.mapped.keys().copied().collect();
    assert_eq!(
        read_ranges, provider_ranges,
        "libc was not requested; the provider's header is not executable"
    );
    assert!(
        read.mapped
            .values()
            .all(|identity| identity == &RangeProof::MapFiles(vm_file(PROVIDER)))
    );

    let mut turned = Io {
        same: false,
        ..Io::healthy()
    };
    assert!(matches!(
        confirm_with(
            &mut turned,
            10_001,
            &prove,
            &mut CaptureWorkBudget::default()
        ),
        Confirmation::Lost(AttributionLoss::GenerationChanged, _)
    ));
}

/// [`Io`] that records the order of the confirmation's OS calls and can
/// kill the pin while the proof reads run (`still_the_same` is false once
/// any `map_files` read has happened).
struct OrderedIo {
    io: Io,
    calls: RefCell<Vec<&'static str>>,
    pin_dies_during_reads: bool,
}

impl OrderedIo {
    fn new(pin_dies_during_reads: bool) -> Self {
        let mut io = Io::healthy();
        for entry in provider_caller()
            .iter()
            .filter(|entry| entry.inode == PROVIDER)
        {
            io.mapped.insert(entry.start, Ok(vm_file(PROVIDER)));
        }
        Self {
            io,
            calls: RefCell::new(Vec::new()),
            pin_dies_during_reads,
        }
    }

    fn record(&self, call: &'static str) {
        self.calls.borrow_mut().push(call);
    }

    fn read(&self) -> bool {
        self.calls.borrow().contains(&"mapped_files")
    }
}

impl ConfirmIo for OrderedIo {
    type Pin = u64;

    fn mapped_file(&mut self, pid: u32, start: u64, end: u64) -> Result<FileIdentity, String> {
        self.io.mapped_file(pid, start, end)
    }

    fn mapped_files(
        &mut self,
        pid: u32,
        ranges: &[(u64, u64)],
    ) -> Vec<Result<FileIdentity, String>> {
        self.record("mapped_files");
        self.io.mapped_files(pid, ranges)
    }

    fn open(&mut self, pid: u32) -> Result<u64, String> {
        self.record("open");
        self.io.open(pid)
    }

    fn start_time(&self, pin: &u64) -> Option<u64> {
        self.io.start_time(pin)
    }

    fn still_the_same(&self, pin: &u64) -> bool {
        self.record("still_the_same");
        self.io.still_the_same(pin) && !(self.pin_dies_during_reads && self.read())
    }

    fn exe(&self, pid: u32) -> Option<ExeIdentity> {
        self.record("exe");
        self.io.exe(pid)
    }

    fn maps(&mut self, pid: u32, budget: &mut CaptureWorkBudget) -> Result<Vec<MapEntry>, String> {
        self.record("maps");
        self.io.maps(pid, budget)
    }

    fn gone(&self, pid: u32) -> bool {
        self.io.gone(pid)
    }
}

/// R1 (C5.6 re-check): the `map_files` proof reads happen inside the pin
/// bracket — after the pidfd opens and the maps are read, before the exe
/// re-read and the one `still_the_same` check that closes the bracket.
/// Reading them after that check would prove a mapping of a generation
/// the pin no longer vouches for.
#[test]
fn the_proof_reads_happen_before_the_pin_is_checked() {
    let prove = BTreeSet::from([key(PROVIDER)]);
    let mut io = OrderedIo::new(false);
    assert!(matches!(
        confirm_with(&mut io, 10_001, &prove, &mut CaptureWorkBudget::default()),
        Confirmation::Confirmed(_)
    ));
    assert_eq!(
        *io.calls.borrow(),
        [
            "open",
            "exe",
            "maps",
            "mapped_files",
            "exe",
            "still_the_same"
        ]
    );
}

/// R1: a pin that dies while the proofs are read loses the confirmation
/// (the reads may be of the next generation's mappings); it is never
/// confirmed.
#[test]
fn a_pin_that_dies_during_the_proof_reads_loses_the_confirmation() {
    let prove = BTreeSet::from([key(PROVIDER)]);
    let mut io = OrderedIo::new(true);
    assert!(matches!(
        confirm_with(&mut io, 10_001, &prove, &mut CaptureWorkBudget::default()),
        Confirmation::Lost(AttributionLoss::GenerationChanged, _)
    ));
    assert!(io.read(), "the proofs were read");
}

/// A deep-scanned representative maps the provider at its path; another
/// process maps a different file at that same path. Only `(device,
/// inode)` and the `vm_file` proof decide: the copy stays unexamined.
#[test]
fn a_same_path_different_file_never_matches_beside_a_deep_scanned_rep() {
    let checks = Checks::default();
    let index = provider_index(&checks);
    let mut copy = object(
        0x1000_0000,
        PROVIDER + 100,
        "/usr/lib/softhsm/libsofthsm2.so",
    );
    copy.extend(object(0x2000_0000, LIBC, "/usr/lib/libc.so.6"));
    let sweep = vec![(10_000, provider_caller()), (10_001, copy)];
    let mut probe = Probe::over(&sweep);
    let attribution = run(&sweep, &BTreeSet::from([10_000]), &index, &mut probe);
    assert!(attribution.members.is_empty(), "{:?}", attribution.members);
    assert!(attribution.losses.is_empty(), "{:?}", attribution.losses);
    assert_eq!(attribution.unexamined, BTreeMap::from([(10_001, 1)]));
}

/// The maps key `8:1` as a `stat` device.
fn key_device_identity(inode: u64) -> FileIdentity {
    FileIdentity {
        dev: libc::makedev(8, 1),
        ino: inode,
    }
}

const EXT4_MAGIC: u64 = 0xef53;
/// tmpfs, btrfs, overlayfs, bcachefs, FUSE, NFS: never on the allowlist.
const ALWAYS_PROVE_MAGICS: [u64; 6] = [
    0x0102_1994,
    0x9123_683e,
    0x794c_7630,
    0xca45_1a4e,
    0x6573_5546,
    0x6969,
];

/// DR-C1b-3: a matched key that is its held file's identity on an
/// allowlisted filesystem skips the per-range `map_files` stat (here every
/// stat would be EPERM); the same identity on tmpfs, btrfs, overlayfs,
/// bcachefs, FUSE or NFS always proves and so fails closed.
#[test]
fn an_identity_key_skips_the_range_proof_only_on_an_allowlisted_filesystem() {
    let sweep = vec![(10_001, provider_caller())];
    let checks_on = |magic| Checks {
        identities: BTreeMap::from([(OBJECT, Ok(key_device_identity(PROVIDER)))]),
        fs_magic: BTreeMap::from([(OBJECT, Some(magic))]),
        ..Checks::default()
    };

    let index = provider_index(&checks_on(EXT4_MAGIC));
    assert_eq!(index.map_files_keys(), BTreeSet::from([key(LIBC)]));
    let mut probe = Probe::over(&sweep);
    probe.denied.insert(10_001);
    let attribution = run(&sweep, &BTreeSet::new(), &index, &mut probe);
    let pids: Vec<u32> = attribution.members.iter().map(|m| m.pid).collect();
    assert_eq!(pids, vec![10_001]);
    assert!(attribution.losses.is_empty(), "{:?}", attribution.losses);

    for magic in ALWAYS_PROVE_MAGICS {
        let index = provider_index(&checks_on(magic));
        assert_eq!(
            index.map_files_keys(),
            BTreeSet::from([key(PROVIDER), key(LIBC)]),
            "{magic:#x}"
        );
        let mut probe = Probe::over(&sweep);
        probe.denied.insert(10_001);
        let attribution = run(&sweep, &BTreeSet::new(), &index, &mut probe);
        assert!(attribution.members.is_empty(), "{magic:#x}");
        assert_eq!(
            attribution.losses,
            BTreeMap::from([(AttributionLoss::MapFilesUnavailable, 1)]),
            "{magic:#x}"
        );
    }

    // On ext4 but the identity is not the key (btrfs-style anon device):
    // still proves.
    let other = Checks {
        fs_magic: BTreeMap::from([(OBJECT, Some(EXT4_MAGIC))]),
        ..Checks::default()
    };
    let index = provider_index(&other);
    assert!(index.map_files_keys().contains(&key(PROVIDER)));
}

/// An examined key that is its file's identity on an allowlisted
/// filesystem counts as examined without a stat; any other examined key
/// still needs every range to stat to an examined file.
#[test]
fn an_examined_identity_key_needs_no_stat() {
    let sweep = vec![(20_001, idle(None))];
    let build = |key_is_identity| {
        KnownKeyIndex::build(
            [(key(PROVIDER), Some(OBJECT))],
            &BTreeMap::from([(key(PROVIDER), OBJECT)]),
            [ExaminedObject {
                key: key(LIBC),
                identity: key_device_identity(LIBC),
                key_is_identity,
            }],
            &Checks::default(),
        )
        .0
    };

    let mut probe = Probe::over(&sweep);
    probe.denied.insert(20_001);
    let attribution = run(&sweep, &BTreeSet::new(), &build(true), &mut probe);
    assert!(
        attribution.unexamined.is_empty(),
        "{:?}",
        attribution.unexamined
    );
    assert_eq!(
        probe.stat_calls,
        Vec::<u32>::new(),
        "no stat for an identity key"
    );

    let mut probe = Probe::over(&sweep);
    probe.denied.insert(20_001);
    let attribution = run(&sweep, &BTreeSet::new(), &build(false), &mut probe);
    assert_eq!(attribution.unexamined, BTreeMap::from([(20_001, 1)]));
    assert_eq!(probe.stat_calls, vec![20_001]);
}

// ---- C5.6 (DR-C1b-3) and its review fixes (R-C56-1) ----

/// Two fresh btrfs subvolumes under `parent` (`BTRFS_IOC_SUBVOL_CREATE`).
fn create_subvolume(parent: &std::path::Path, name: &str) {
    use std::os::fd::AsRawFd as _;
    #[repr(C)]
    struct VolArgs {
        fd: i64,
        name: [u8; 4088],
    }
    // musl `ioctl` takes a c_int request, glibc a c_ulong one; the
    // number fits both.
    #[cfg(target_env = "musl")]
    const BTRFS_IOC_SUBVOL_CREATE: libc::c_int = 0x5000_940e;
    #[cfg(not(target_env = "musl"))]
    const BTRFS_IOC_SUBVOL_CREATE: libc::c_ulong = 0x5000_940e;
    let dir = std::fs::File::open(parent).unwrap();
    let mut args = VolArgs {
        fd: 0,
        name: [0; 4088],
    };
    args.name[..name.len()].copy_from_slice(name.as_bytes());
    // SAFETY: a valid directory fd and a NUL-terminated name in a
    // correctly sized btrfs_ioctl_vol_args.
    let rc = unsafe { libc::ioctl(dir.as_raw_fd(), BTRFS_IOC_SUBVOL_CREATE, &args) };
    assert_eq!(rc, 0, "{}", std::io::Error::last_os_error());
}

/// A forked, quiescent target: it maps each requested file (one page,
/// read-only, executable when asked) and reports the addresses; on `s` it
/// unmaps the first page and maps that path again at the same address with
/// the same protection (whatever file the path names now), then
/// acknowledges. A6: a caller is a process with an executable mapping, so
/// [`Self::spawn`] maps `r-x`; [`Self::spawn_with`] can add data-only
/// (`r--`) mappings.
struct SwapChild {
    pid: libc::pid_t,
    command: std::os::fd::OwnedFd,
    reply: std::os::fd::OwnedFd,
    address: u64,
    addresses: Vec<u64>,
}

#[derive(Debug, PartialEq, Eq)]
struct BindSetupError {
    stage: &'static str,
    errno: i32,
}

/// Child-local reply: stage, errno, address, actual opened-file dev and ino.
/// All words are initialized integers; this is private to one fork's pipe.
fn decode_bind_ready(words: [u64; 5]) -> Result<(u64, FileIdentity), BindSetupError> {
    let protocol = || BindSetupError {
        stage: "reply",
        errno: libc::EPROTO,
    };
    if words[0] != 0 {
        let stage = match words[0] {
            1 => "unshare",
            2 => "make-private",
            3 => "bind",
            4 => "open-alias",
            5 => "stat-alias",
            6 => "stat-held-source",
            7 => "source-identity",
            8 => "mmap",
            9 => "stat-child-namespace",
            10 => "namespace-unchanged",
            _ => return Err(protocol()),
        };
        let errno = i32::try_from(words[1])
            .ok()
            .filter(|value| *value > 0)
            .ok_or_else(protocol)?;
        return Err(BindSetupError { stage, errno });
    }
    if words[1] != 0 || words[2] == 0 || words[2].checked_add(4096).is_none() || words[4] == 0 {
        return Err(protocol());
    }
    Ok((
        words[2],
        FileIdentity {
            dev: words[3],
            ino: words[4],
        },
    ))
}

fn read_bind_ready(fd: std::os::fd::BorrowedFd<'_>) -> Result<(u64, FileIdentity), BindSetupError> {
    use std::os::fd::AsRawFd as _;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let mut bytes = [0u8; 40];
    let mut have = 0;
    while have < bytes.len() {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            return Err(BindSetupError {
                stage: "ready-deadline",
                errno: libc::ETIMEDOUT,
            });
        }
        let mut poll = libc::pollfd {
            fd: fd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: one initialized pollfd, followed by a read into the owned buffer.
        let ready = unsafe { libc::poll(&raw mut poll, 1, remaining.as_millis().max(1) as i32) };
        if ready < 0 {
            let errno = std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::EIO);
            if errno == libc::EINTR {
                continue;
            }
            return Err(BindSetupError {
                stage: "ready-poll",
                errno,
            });
        }
        if ready == 0 {
            continue;
        }
        // SAFETY: the remaining slice is writable and the polled descriptor is live.
        let got = unsafe {
            libc::read(
                fd.as_raw_fd(),
                bytes[have..].as_mut_ptr().cast(),
                bytes.len() - have,
            )
        };
        if got <= 0 {
            let errno = if got == 0 {
                libc::EPIPE
            } else {
                std::io::Error::last_os_error()
                    .raw_os_error()
                    .unwrap_or(libc::EIO)
            };
            if errno == libc::EINTR {
                continue;
            }
            return Err(BindSetupError {
                stage: "ready-read",
                errno,
            });
        }
        have += got as usize;
    }
    decode_bind_ready(std::array::from_fn(|index| {
        u64::from_ne_bytes(bytes[index * 8..(index + 1) * 8].try_into().unwrap())
    }))
}

fn reap_owned_swap_child(pid: libc::pid_t) {
    // SAFETY: this PID is an owned, unreaped fork child, including startup failures.
    unsafe {
        libc::kill(pid, libc::SIGKILL);
        loop {
            if libc::waitpid(pid, std::ptr::null_mut(), 0) >= 0 {
                break;
            }
            if std::io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
                break;
            }
        }
    }
}

struct PendingBindChild(Option<libc::pid_t>);

impl Drop for PendingBindChild {
    fn drop(&mut self) {
        if let Some(pid) = self.0 {
            reap_owned_swap_child(pid);
        }
    }
}
