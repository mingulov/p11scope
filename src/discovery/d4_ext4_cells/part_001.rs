
/// Named-precondition gate: root (loop mounts), loop, mkfs.ext4 and
/// the map_files capability. Any miss FAILS with its name; nothing
/// here ever skips.
fn ext4_preflight() -> Result<(), String> {
    if unsafe { libc::geteuid() } != 0 {
        return Err("EXT4-PREFLIGHT root: loop mounts and map_files need root".into());
    }
    if std::fs::metadata("/dev/loop-control").is_err() {
        return Err("EXT4-PREFLIGHT loop: /dev/loop-control is missing".into());
    }
    if !mkfs_ext4_present() {
        return Err("EXT4-PREFLIGHT mkfs.ext4: no mkfs.ext4 on PATH".into());
    }
    probe_map_files_capability()
}

fn mkfs_ext4_present() -> bool {
    std::env::var_os("PATH").is_some_and(|paths| {
        std::env::split_paths(&paths).any(|dir| dir.join("mkfs.ext4").is_file())
    })
}

/// Open one of this process's own file-map map_files entries: without
/// the capability no range proof is possible. Only real file lines
/// count as attempts.
fn probe_map_files_capability() -> Result<(), String> {
    let maps = std::fs::read_to_string("/proc/self/maps")
        .map_err(|error| format!("EXT4-PREFLIGHT map_files: /proc/self/maps: {error}"))?;
    let mut tried = 0;
    for line in maps.lines() {
        let mut fields = line.split_whitespace();
        let range = fields.next().unwrap_or("");
        let pathname = fields.nth(4).unwrap_or("");
        if !pathname.contains('/') {
            continue;
        }
        let Some((start, end)) = range.split_once('-') else {
            continue;
        };
        tried += 1;
        let entry = format!("/proc/self/map_files/{start}-{end}");
        match std::fs::File::open(&entry) {
            Ok(_) => return Ok(()),
            Err(error) if tried < 8 => {
                use std::io::ErrorKind as Kind;
                match error.kind() {
                    Kind::NotFound => continue,
                    _ => {
                        return Err(format!("EXT4-PREFLIGHT map_files: {entry}: {error}"));
                    }
                }
            }
            Err(error) => {
                return Err(format!("EXT4-PREFLIGHT map_files: {entry}: {error}"));
            }
        }
    }
    Err(format!(
        "EXT4-PREFLIGHT map_files: no provable file mapping found ({tried} tried)"
    ))
}

/// Whether the running kernel predates 6.x (the denial path asserts
/// a probe failure there instead of qualifying the cell; the BTF gate
/// still refuses first where BTF is ineligible).
fn ext4_pre_6() -> Result<bool, String> {
    let release = std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .map_err(|error| format!("EXT4-PREFLIGHT kernel-release: {error}"))?;
    let major = release
        .trim()
        .split('.')
        .next()
        .ok_or_else(|| format!("EXT4-PREFLIGHT kernel-release: no major in {release:?}"))?;
    let major: u64 = major
        .parse()
        .map_err(|_| format!("EXT4-PREFLIGHT kernel-release: no major in {release:?}"))?;
    Ok(major < 6)
}

/// One side of a BRSV (stat-vs-map_files pair): the identity numbers
/// plus the staleness witnesses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Ext4Stat {
    dev: u64,
    ino: u64,
    size: u64,
    mtime_secs: i64,
    mtime_nanos: i64,
}

impl Ext4Stat {
    fn of(metadata: &std::fs::Metadata) -> Self {
        use std::os::unix::fs::MetadataExt as _;
        Self {
            dev: metadata.dev(),
            ino: metadata.ino(),
            size: metadata.len(),
            mtime_secs: metadata.mtime(),
            mtime_nanos: metadata.mtime_nsec(),
        }
    }
}

/// Ground truth recorded per side: the rendered maps line, the
/// map_files stat, the path stat (the BRSV pair) and the statfs magic.
struct Ext4Truth {
    maps_line: String,
    map_files: Ext4Stat,
    path_stat: Ext4Stat,
    statfs_magic: u64,
}

impl Ext4Truth {
    /// The maps key of the recorded line, parsed with the production
    /// parser (a line that refuses to parse fails the row, never joins
    /// by luck).
    fn maps_key(&self) -> ObjectKey {
        let entries = p11scope_manifest::maps::parse_maps(self.maps_line.as_bytes())
            .expect("recorded maps line parses");
        assert_eq!(entries.len(), 1, "one recorded line");
        ObjectKey::of(&entries[0])
    }

    /// The BRSV agrees on identity and staleness: one live file.
    fn brsv_equal(&self) -> bool {
        self.map_files == self.path_stat
    }

    /// The BRSV agrees on identity numbers alone: recycled or live.
    fn brsv_ino_equal(&self) -> bool {
        self.map_files.dev == self.path_stat.dev && self.map_files.ino == self.path_stat.ino
    }
}

/// Record ground truth for one mapped range of `pid`: the actual
/// /proc/<pid>/maps line, the map_files stat, the path stat and the
/// map_files statfs magic.
fn record_ext4_truth(
    pid: u32,
    range: (u64, u64),
    path: &std::path::Path,
) -> Result<Ext4Truth, String> {
    let maps = std::fs::read_to_string(format!("/proc/{pid}/maps"))
        .map_err(|error| format!("ext4 truth maps {pid}: {error}"))?;
    let prefix = format!("{:x}-{:x} ", range.0, range.1);
    let maps_line = maps
        .lines()
        .find(|line| line.starts_with(&prefix))
        .ok_or_else(|| format!("ext4 truth: no maps line for {prefix:?} of {pid}"))?
        .to_string();
    let entry = format!("/proc/{pid}/map_files/{:x}-{:x}", range.0, range.1);
    let map_files = std::fs::metadata(&entry)
        .map_err(|error| format!("ext4 truth map_files {entry}: {error}"))?;
    let path_stat = std::fs::metadata(path)
        .map_err(|error| format!("ext4 truth path {}: {error}", path.display()))?;
    Ok(Ext4Truth {
        maps_line,
        map_files: Ext4Stat::of(&map_files),
        path_stat: Ext4Stat::of(&path_stat),
        statfs_magic: statfs_magic(&entry)?,
    })
}

fn statfs_magic(path: &str) -> Result<u64, String> {
    let mut stat = std::mem::MaybeUninit::<libc::statfs>::uninit();
    let c_path =
        std::ffi::CString::new(path).map_err(|error| format!("ext4 statfs path: {error}"))?;
    // SAFETY: a valid path with a writable buffer, read only on success.
    if unsafe { libc::statfs(c_path.as_ptr(), stat.as_mut_ptr()) } != 0 {
        return Err(format!(
            "ext4 statfs {path}: {}",
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: initialized by the successful statfs.
    // `f_type` is signed on glibc and unsigned on musl; the magic fits both.
    #[allow(clippy::unnecessary_cast)]
    Ok(unsafe { stat.assume_init().f_type } as u64 & 0xffff_ffff)
}

/// The live-side BRSV: identity and staleness all agree.
fn assert_brsv_live(truth: &Ext4Truth) -> Result<(), String> {
    if !truth.brsv_equal() {
        return Err(format!(
            "ext4 BRSV: live side must agree, map_files {:?} vs path {:?}",
            truth.map_files, truth.path_stat
        ));
    }
    Ok(())
}

/// The replaced-path BRSV with a FRESH number: map_files still names
/// the old (deleted) file while the path names its temp+rename
/// replacement. A recycled number here would fail the row — a live
/// deleted-mapping holder and a recycled number cannot coexist.
fn assert_brsv_changed(truth: &Ext4Truth) -> Result<(), String> {
    if truth.brsv_ino_equal() {
        return Err(format!(
            "ext4 BRSV: temp+rename must take a fresh number, map_files {:?} vs path {:?}",
            truth.map_files, truth.path_stat
        ));
    }
    Ok(())
}

/// One-token BRSV summary for the verdict log.
fn brsv_verdict(truth: &Ext4Truth) -> &'static str {
    if truth.brsv_equal() {
        "brsv=live"
    } else if truth.brsv_ino_equal() {
        "brsv=replaced"
    } else {
        "brsv=changed"
    }
}

/// Replacement through a temp sibling plus rename: the new file takes
/// a FRESH number (allocated while the old file still exists), so this
/// never recycles — the deleted-mapping row's shape, never inode reuse.
/// Returns the old and new inode numbers.
fn replace_file(path: &std::path::Path, bytes: Vec<u8>) -> Result<(u64, u64), String> {
    use std::os::unix::fs::MetadataExt as _;
    let old_ino = std::fs::metadata(path)
        .map_err(|error| format!("ext4 replace stat {}: {error}", path.display()))?
        .ino();
    let sibling = path.with_extension("new");
    std::fs::write(&sibling, bytes)
        .map_err(|error| format!("ext4 replace write {}: {error}", sibling.display()))?;
    std::fs::rename(&sibling, path)
        .map_err(|error| format!("ext4 replace rename {}: {error}", path.display()))?;
    let new_ino = std::fs::metadata(path)
        .map_err(|error| format!("ext4 replace restat {}: {error}", path.display()))?
        .ino();
    Ok((old_ino, new_ino))
}

/// A filesystem identity number pair: (st_dev, st_ino).
type Ext4Identity = (u64, u64);

/// Delete-then-create replacement: the old path is unlinked BEFORE the
/// new bytes are written, so a freed inode number is immediately
/// reusable on a journaled ext4. `between` runs after the unlink and
/// before the create (the ordinary guard observes the path missing
/// there). Returns the old and new identity; the rows fail closed
/// when the number is not recycled.
fn replace_by_delete_create(
    path: &std::path::Path,
    bytes: Vec<u8>,
    mut between: impl FnMut(),
) -> Result<(Ext4Identity, Ext4Identity), String> {
    use std::os::unix::fs::MetadataExt as _;
    let old = std::fs::metadata(path)
        .map_err(|error| format!("ext4 replace stat {}: {error}", path.display()))?;
    let before = (old.dev(), old.ino());
    std::fs::remove_file(path)
        .map_err(|error| format!("ext4 replace unlink {}: {error}", path.display()))?;
    between();
    std::fs::write(path, bytes)
        .map_err(|error| format!("ext4 replace write {}: {error}", path.display()))?;
    let new = std::fs::metadata(path)
        .map_err(|error| format!("ext4 replace restat {}: {error}", path.display()))?;
    Ok((before, (new.dev(), new.ino())))
}

fn find_line(snapshot: &[MapEntry], range: (u64, u64), perms: [u8; 4]) -> Result<MapEntry, String> {
    snapshot
        .iter()
        .find(|entry| (entry.start, entry.end) == range && entry.permissions == perms)
        .cloned()
        .ok_or_else(|| format!("ext4 snapshot: no {perms:?} line for {range:08x?} in {snapshot:?}"))
}

/// The dead holder's line: the range still maps, but its pathname
/// carries the ` (deleted)` suffix. A range-matching line without the
/// suffix fails the row — the premise, not the verdict, broke.
fn find_line_deleted(snapshot: &[MapEntry], range: (u64, u64)) -> Result<MapEntry, String> {
    let line = snapshot
        .iter()
        .find(|entry| (entry.start, entry.end) == range)
        .cloned()
        .ok_or_else(|| format!("ext4 snapshot: no line for {range:08x?} in {snapshot:?}"))?;
    let deleted = line
        .raw_path
        .as_deref()
        .is_some_and(|raw| raw.ends_with(b" (deleted)"));
    if !deleted {
        return Err(format!(
            "ext4 snapshot: line for {range:08x?} lost its (deleted) suffix: {line:?}"
        ));
    }
    Ok(line)
}

/// Pin the held file through the loop path on the anchor key, like
/// production pins a provider (self-mapping probe included).
fn ext4_pin(
    path: &std::path::Path,
    key: ObjectKey,
) -> Result<
    (
        crate::discovery::identity::PinnedObjects,
        crate::discovery::identity::PinnedObjectId,
    ),
    String,
> {
    use crate::discovery::identity::test_fixture::real_scan_pin;
    use sha2::{Digest, Sha256};
    let bytes = std::fs::read(path).map_err(|error| format!("ext4 pin read: {error}"))?;
    let digest = p11scope_manifest::identity::hex(&Sha256::digest(&bytes));
    let pins = real_scan_pin(path, Some(key), 0, &digest);
    let object = pins.pinned().next().expect("held-file pin").id;
    Ok((pins, object))
}

fn ext4_index(
    key: ObjectKey,
    object: crate::discovery::identity::PinnedObjectId,
    pins: &crate::discovery::identity::PinnedObjects,
) -> KnownKeyIndex {
    let (index, refused) = KnownKeyIndex::build(
        [(key, Some(object))],
        &BTreeMap::from([(key, object)]),
        [],
        pins,
    );
    assert!(
        refused.is_empty(),
        "index admission refuses nothing: {refused:?}"
    );
    index
}

/// What the kernel leg observably did: the fallback ledger, the
/// userspace reads it performed, the instrumented `bpf()` wrapper calls
/// across the leg, and the index preconditions. Identity rows carry the
/// no-proof classification with no per-range key; the stale-key row
/// carries its unusable-line classification with the key in the prove
/// set (refused before proof). (Installed anchor slots are asserted on
/// the index directly by the drivers: anchors install for arena-mapped
/// files on any filesystem.)
struct Ext4LegEvidence {
    fallback: crate::discovery::kernel_identity::KernelFallbackTotals,
    userspace_reads: usize,
    bpf_calls: u64,
    per_range_key: bool,
    no_proof_classification: Option<&'static str>,
}

/// The tabled outcome for one ext4 row: the stale sweep's refusal
/// under a recycled number, the deleted line's named refusal under a
/// fresh number, the live holder's identity edge, the wrong-file
/// negative, the live byte-identical copy's refusal under a fresh
/// number, or the data-only zero-demand row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ext4Expect {
    RecycledRefused,
    DeletedMappingStaleKey,
    LiveHolderEdge,
    WrongFileNone,
    LiveCopyNone,
    DataOnlyNone,
}

/// Whether the row behind `expected` binds a replacement file under a stale
/// key, so its index key needs per-range proof: only the deleted-mapping
/// row does (its kernel leg still runs zero proof — the unusable line
/// refuses first). The stale-key driver asserts this; the ordinary
/// precondition test pins it per row shape without root.
fn ext4_row_takes_per_range_proof(expected: Ext4Expect) -> bool {
    matches!(expected, Ext4Expect::DeletedMappingStaleKey)
}

fn ext4_edge(pid: u32, key: ObjectKey, out: &SweepAttribution, side: &str) -> Result<(), String> {
    let members: Vec<u32> = out.members.iter().map(|member| member.pid).collect();
    if members != [pid] {
        return Err(format!(
            "ext4 {side}: expected edge for {pid}, members {members:?} losses {:?} probed {}",
            out.losses, out.probed
        ));
    }
    if !out.losses.is_empty() {
        return Err(format!("ext4 {side}: edge with losses {:?}", out.losses));
    }
    if out.probed != 1 {
        return Err(format!("ext4 {side}: edge with probed {}", out.probed));
    }
    let keys: Vec<ObjectKey> = out.members[0].objects.iter().map(|o| o.key).collect();
    if keys != [key] {
        return Err(format!(
            "ext4 {side}: edge for {keys:?}, row key is {key:?}"
        ));
    }
    Ok(())
}

/// The deleted-mapping refusal: the all-unusable early return, so no
/// probe ran and probed stays zero on both backends.
fn ext4_deleted(out: &SweepAttribution, side: &str) -> Result<(), String> {
    if !out.members.is_empty()
        || out.losses != BTreeMap::from([(AttributionLoss::DeletedMapping, 1)])
        || out.probed != 0
    {
        return Err(format!(
            "ext4 {side}: expected named deleted refusal, members {:?} losses {:?} probed {}",
            out.members.iter().map(|m| m.pid).collect::<Vec<_>>(),
            out.losses,
            out.probed
        ));
    }
    Ok(())
}

/// The exited-holder refusal: the stale sweep probed once, the holder
/// was provably gone, and nothing joined on either backend.
fn ext4_exited(pid: u32, out: &SweepAttribution, side: &str) -> Result<(), String> {
    if !out.members.is_empty()
        || !out.losses.is_empty()
        || out.probed != 1
        || out.exited != BTreeSet::from([pid])
    {
        return Err(format!(
            "ext4 {side}: expected exited-holder refusal, members {:?} losses {:?} probed {} exited {:?}",
            out.members.iter().map(|m| m.pid).collect::<Vec<_>>(),
            out.losses,
            out.probed,
            out.exited
        ));
    }
    Ok(())
}

fn ext4_no_candidate(out: &SweepAttribution, side: &str) -> Result<(), String> {
    if !out.members.is_empty() || out.probed != 0 || !out.losses.is_empty() {
        return Err(format!(
            "ext4 {side}: expected no candidate, members {:?} losses {:?} probed {}",
            out.members.iter().map(|m| m.pid).collect::<Vec<_>>(),
            out.losses,
            out.probed
        ));
    }
    Ok(())
}

/// Assert one ext4 row: the maps-key premise from both sides'
/// recorded lines first (a violated premise fails the row, never
/// passes by luck), then the statfs-magic and BRSV premises, then the
/// per-backend outcomes, then the kernel-leg evidence — always a
/// no-proof classification, never kernel parity.
#[allow(clippy::too_many_arguments)]
fn assert_ext4_outcome(
    pid: u32,
    target: &Ext4Truth,
    anchor: &Ext4Truth,
    userspace: &SweepAttribution,
    kernel: &SweepAttribution,
    evidence: &Ext4LegEvidence,
    expected: Ext4Expect,
) -> Result<(), String> {
    fn classified(evidence: &Ext4LegEvidence) -> Result<(), String> {
        if evidence.no_proof_classification != Some("no kernel proof (identity key)") {
            return Err("ext4 kernel: every ext4 leg needs its no-proof classification".into());
        }
        // Identity keys skip per-range proof through the map_files_keys
        // exclusion, not through missing slots: anchors install for
        // arena-mapped files on any filesystem, and the drivers assert
        // the installed slots directly.
        if evidence.per_range_key {
            return Err("ext4 kernel: an identity key takes no per-range proof".into());
        }
        Ok(())
    }
    fn classified_stale(evidence: &Ext4LegEvidence) -> Result<(), String> {
        if evidence.no_proof_classification != Some("no kernel proof (unusable line)") {
            return Err("ext4 kernel: the stale-key leg needs its no-proof classification".into());
        }
        // The stale key names the deleted file while the pinned object is
        // its replacement, so the key stays a per-range key: the
        // unusable-line early return refuses before any proof runs (zero
        // fallback, zero reads), never because the key is identity.
        if !evidence.per_range_key {
            return Err("ext4 kernel: a stale key stays a per-range key".into());
        }
        Ok(())
    }
    fn zero_run(evidence: &Ext4LegEvidence) -> Result<(), String> {
        let fallback = &evidence.fallback;
        if fallback.passes != 0
            || fallback.pids != 0
            || fallback.keys != 0
            || fallback.first_reason.is_some()
        {
            return Err(format!(
                "ext4 kernel: zero targets means zero fallback, yet {fallback:?}"
            ));
        }
        if evidence.userspace_reads != 0 {
            return Err("ext4 kernel: zero targets means zero userspace reads".into());
        }
        if evidence.bpf_calls != 0 {
            return Err(format!(
                "ext4 kernel: zero targets means zero bpf() calls, yet {}",
                evidence.bpf_calls
            ));
        }
        Ok(())
    }
    if target.statfs_magic != 0xef53 || anchor.statfs_magic != 0xef53 {
        return Err(format!(
            "ext4 row needs the ext4 magic on both sides, {:#x} vs {:#x}",
            target.statfs_magic, anchor.statfs_magic
        ));
    }
    let keys_equal = target.maps_key() == anchor.maps_key();
    let row_key = target.maps_key();
    match expected {
        Ext4Expect::RecycledRefused => {
            if target.maps_line.contains("(deleted)") || anchor.maps_line.contains("(deleted)") {
                return Err("ext4 recycled premise needs two live lines".into());
            }
            if !keys_equal {
                return Err("ext4 recycled premise needs the recycled key".into());
            }
            assert_brsv_live(target)?;
            assert_brsv_live(anchor)?;
            ext4_exited(pid, userspace, "userspace")?;
            ext4_exited(pid, kernel, "kernel")?;
            classified(evidence)?;
            zero_run(evidence)?;
            Ok(())
        }
        Ext4Expect::DeletedMappingStaleKey => {
            if !target.maps_line.contains("(deleted)") {
                return Err("ext4 deleted-mapping premise needs the (deleted) line".into());
            }
            if anchor.maps_line.contains("(deleted)") {
                return Err("ext4 deleted-mapping premise needs a live anchor line".into());
            }
            if keys_equal {
                return Err("ext4 deleted-mapping premise needs a fresh number".into());
            }
            assert_brsv_changed(target)?;
            assert_brsv_live(anchor)?;
            ext4_deleted(userspace, "userspace")?;
            ext4_deleted(kernel, "kernel")?;
            classified_stale(evidence)?;
            zero_run(evidence)?;
            Ok(())
        }
        Ext4Expect::LiveHolderEdge => {
            if target.maps_line.contains("(deleted)") || anchor.maps_line.contains("(deleted)") {
                return Err("ext4 live-holder premise needs live lines".into());
            }
            if !keys_equal {
                return Err("ext4 live-holder premise needs equal maps keys".into());
            }
            assert_brsv_live(target)?;
            assert_brsv_live(anchor)?;
            ext4_edge(pid, row_key, userspace, "userspace")?;
            // The kernel leg reaches the same edge through its
            // AnchorNotInstalled userspace fallback, proving nothing —
            // and reading nothing, since the prove set is empty.
            ext4_edge(pid, row_key, kernel, "kernel")?;
            classified(evidence)?;
            if evidence.fallback.first_reason
                != Some(crate::discovery::kernel_identity::KernelFallbackReason::AnchorNotInstalled)
            {
                return Err(format!(
                    "ext4 live-holder needs AnchorNotInstalled, got {:?}",
                    evidence.fallback.first_reason
                ));
            }
            if evidence.userspace_reads != 0 {
                return Err("ext4 live-holder: the identity-key fallback reads nothing".into());
            }
            if evidence.bpf_calls != 0 {
                return Err(format!(
                    "ext4 live-holder: the edge without proof runs zero targets, yet {} bpf() calls",
                    evidence.bpf_calls
                ));
            }
            Ok(())
        }
        Ext4Expect::WrongFileNone => {
            if keys_equal {
                return Err("ext4 wrong-file premise needs differing maps keys".into());
            }
            assert_brsv_live(target)?;
            assert_brsv_live(anchor)?;
            ext4_no_candidate(userspace, "userspace")?;
            ext4_no_candidate(kernel, "kernel")?;
            classified(evidence)?;
            zero_run(evidence)?;
            Ok(())
        }
        Ext4Expect::LiveCopyNone => {
            if keys_equal {
                return Err(
                    "ext4 live-copy premise needs differing maps keys (a different inode)".into(),
                );
            }
            assert_brsv_live(target)?;
            assert_brsv_live(anchor)?;
            ext4_no_candidate(userspace, "userspace")?;
            ext4_no_candidate(kernel, "kernel")?;
            classified(evidence)?;
            zero_run(evidence)?;
            Ok(())
        }
        Ext4Expect::DataOnlyNone => {
            if !keys_equal {
                return Err("ext4 data-only premise needs equal maps keys (same file)".into());
            }
            assert_brsv_live(target)?;
            assert_brsv_live(anchor)?;
            ext4_no_candidate(userspace, "userspace")?;
            ext4_no_candidate(kernel, "kernel")?;
            classified(evidence)?;
            zero_run(evidence)?;
            Ok(())
        }
    }
}

/// Userspace attribution of one ext4 mapper through the production
/// probe.
fn d4_ext4_attribute_pid(
    pid: u32,
    snapshot: Vec<MapEntry>,
    index: &KnownKeyIndex,
) -> SweepAttribution {
    attribute_unselected(
        &[(pid, snapshot)],
        &BTreeSet::new(),
        &BTreeSet::new(),
        index,
        &mut OsMemberProbe::default(),
        &mut CaptureWorkBudget::default(),
    )
}

/// Kernel leg for a row whose confirm never reaches proof (the stale
/// sweep names an exited holder, the line is unusable, the keys differ,
/// or a data-only mapping): zero fallback and zero reads — so a vacuous
/// kernel leg cannot pass. The outcome carries the refusal or nothing,
/// per row.
#[allow(clippy::too_many_arguments)]
fn d4_ext4_kernel_no_run_identity_for_pid(
    pid: u32,
    snapshot: Vec<MapEntry>,
    pins: &crate::discovery::identity::PinnedObjects,
    object: crate::discovery::identity::PinnedObjectId,
    key: ObjectKey,
    session: &mut crate::discovery::kernel_identity::IdentitySession,
    generation: u64,
) -> (SweepAttribution, Ext4LegEvidence) {
    use crate::discovery::kernel_identity::{AnchorPass, ExaminedCustody, KernelMemberProbe};
    use std::sync::{Arc, Mutex};
    let mut index = ext4_index(key, object, pins);
    assert!(
        !index.map_files_keys().contains(&key),
        "ext4 identity key takes no per-range proof"
    );
    let owner = ReservationOwner::for_examined(SegmentPolicy::from_headroom(10, 0, 0), 0);
    let mut custody = ExaminedCustody::new(owner, BTreeMap::new());
    custody
        .reconcile(SegmentPolicy::from_headroom(6, 1, 1))
        .expect("shared physical reservation owner");
    let pass = AnchorPass::prepare(pins, [(key, object)], custody);
    assert!(pass.fallback.is_empty(), "{:?}", pass.fallback);
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut installed = session
        .install_anchors(pass, generation, deadline)
        .expect("install actual held-file anchors");
    let trace = Arc::new(Mutex::new(ProofTrace::default()));
    // Zero-target measurement: every attempted run creates its link +
    // iterator through the instrumented wrapper (counted before
    // dispatch, failures too), and nothing else in this window does —
    // so a zero delta is zero target runs. Exactness needs the
    // single-test privileged process, like the 5.15 denial cell.
    let bpf_before = crate::attach::identity_iter::test_bpf_call_count();
    let out = {
        let mut probe = KernelMemberProbe::new(
            &mut installed,
            OsConfirmIo::with_pool(None).observing(trace.clone()),
            deadline,
        );
        probe
            .install_expectations(&mut index)
            .expect("actual validated anchor expectations");
        assert!(
            index
                .match_slots
                .get(&key)
                .is_some_and(|slots| !slots.is_empty()),
            "anchors install for the arena-mapped file on any filesystem"
        );
        let mut budget = CaptureWorkBudget::default();
        assert!(
            !budget.has_collection_work(),
            "exercise actual kernel proof, not scoped fallback"
        );
        attribute_unselected(
            &[(pid, snapshot)],
            &BTreeSet::new(),
            &BTreeSet::new(),
            &index,
            &mut probe,
            &mut budget,
        )
    };
    let bpf_after = crate::attach::identity_iter::test_bpf_call_count();
    let bpf_delta = bpf_after - bpf_before;
    assert_eq!(
        bpf_delta, 0,
        "no-run leg issued {bpf_delta} bpf() calls: a target ran"
    );
    assert!(out.members.is_empty(), "no candidate confirms: {out:?}");
    drop(installed);
    let fallback = session.fallback_totals();
    assert_eq!(fallback.passes, 0, "no-run leg falls back nowhere");
    assert_eq!(fallback.pids, 0, "no-run leg falls back nowhere");
    assert_eq!(fallback.keys, 0, "no-run leg falls back nowhere");
    assert_eq!(fallback.first_reason, None, "no-run leg falls back nowhere");
    let reads = trace.lock().unwrap().reads.len();
    assert_eq!(reads, 0, "no-run leg reads nothing");
    let evidence = Ext4LegEvidence {
        fallback,
        userspace_reads: reads,
        bpf_calls: bpf_delta,
        per_range_key: false,
        no_proof_classification: Some("no kernel proof (identity key)"),
    };
    (out, evidence)
}

/// Kernel leg for a row whose key is stale: the deleted file's number
/// bound to its replacement object, so the key stays a per-range key even
/// though the unusable-line early return refuses before any proof runs —
/// zero fallback and zero reads, with the named refusal as the outcome, so
/// a vacuous kernel leg cannot pass.
#[allow(clippy::too_many_arguments)]
fn d4_ext4_kernel_no_run_stale_key_for_pid(
    pid: u32,
    snapshot: Vec<MapEntry>,
    pins: &crate::discovery::identity::PinnedObjects,
    object: crate::discovery::identity::PinnedObjectId,
    key: ObjectKey,
    session: &mut crate::discovery::kernel_identity::IdentitySession,
    generation: u64,
    expected: Ext4Expect,
) -> (SweepAttribution, Ext4LegEvidence) {
    use crate::discovery::kernel_identity::{AnchorPass, ExaminedCustody, KernelMemberProbe};
    use std::sync::{Arc, Mutex};
    assert!(
        ext4_row_takes_per_range_proof(expected),
        "ext4 {expected:?} is not a stale-key row"
    );
    let mut index = ext4_index(key, object, pins);
    assert!(
        index.map_files_keys().contains(&key),
        "ext4 stale key stays a per-range key: the pinned object is its replacement"
    );
    let owner = ReservationOwner::for_examined(SegmentPolicy::from_headroom(10, 0, 0), 0);
    let mut custody = ExaminedCustody::new(owner, BTreeMap::new());
    custody
        .reconcile(SegmentPolicy::from_headroom(6, 1, 1))
        .expect("shared physical reservation owner");
    let pass = AnchorPass::prepare(pins, [(key, object)], custody);
    assert!(pass.fallback.is_empty(), "{:?}", pass.fallback);
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut installed = session
        .install_anchors(pass, generation, deadline)
        .expect("install actual held-file anchors");
    let trace = Arc::new(Mutex::new(ProofTrace::default()));
    // Zero-target measurement: every attempted run creates its link +
    // iterator through the instrumented wrapper (counted before
    // dispatch, failures too), and nothing else in this window does —
    // so a zero delta is zero target runs. Exactness needs the
    // single-test privileged process, like the 5.15 denial cell.
    let bpf_before = crate::attach::identity_iter::test_bpf_call_count();
    let out = {
        let mut probe = KernelMemberProbe::new(
            &mut installed,
            OsConfirmIo::with_pool(None).observing(trace.clone()),
            deadline,
        );
        probe
            .install_expectations(&mut index)
            .expect("actual validated anchor expectations");
        assert!(
            index
                .match_slots
                .get(&key)
                .is_some_and(|slots| !slots.is_empty()),
            "anchors install for the arena-mapped file on any filesystem"
        );
        let mut budget = CaptureWorkBudget::default();
        assert!(
            !budget.has_collection_work(),
            "exercise actual kernel proof, not scoped fallback"
        );
        attribute_unselected(
            &[(pid, snapshot)],
            &BTreeSet::new(),
            &BTreeSet::new(),
            &index,
            &mut probe,
            &mut budget,
        )
    };
    let bpf_after = crate::attach::identity_iter::test_bpf_call_count();
    let bpf_delta = bpf_after - bpf_before;
    assert_eq!(
        bpf_delta, 0,
        "no-run leg issued {bpf_delta} bpf() calls: a target ran"
    );
    assert!(out.members.is_empty(), "no candidate confirms: {out:?}");
    drop(installed);
    let fallback = session.fallback_totals();
    assert_eq!(fallback.passes, 0, "no-run leg falls back nowhere");
    assert_eq!(fallback.pids, 0, "no-run leg falls back nowhere");
    assert_eq!(fallback.keys, 0, "no-run leg falls back nowhere");
    assert_eq!(fallback.first_reason, None, "no-run leg falls back nowhere");
    let reads = trace.lock().unwrap().reads.len();
    assert_eq!(reads, 0, "no-run leg reads nothing");
    let evidence = Ext4LegEvidence {
        fallback,
        userspace_reads: reads,
        bpf_calls: bpf_delta,
        per_range_key: true,
        no_proof_classification: Some("no kernel proof (unusable line)"),
    };
    (out, evidence)
}
