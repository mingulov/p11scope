
/// Overlay lane by the `file_user_inode` boundary: A renders the
/// backing inode in maps (pre-6.8), B the overlay inode (6.8+).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OverlayLane {
    A,
    B,
}

impl OverlayLane {
    /// Pure lane rule over a `/proc/sys/kernel/osrelease` string: below
    /// 6.8 is A, 6.8+ is B; pre-6 and garbage refuse.
    fn of_release(release: &str) -> Result<Self, String> {
        let (major, minor) = crate::doctor::parse_major_minor(release.trim())
            .ok_or_else(|| format!("OVERLAY-PREFLIGHT lane: unparseable release {release:?}"))?;
        if major < 6 {
            return Err(format!(
                "OVERLAY-PREFLIGHT lane: pre-6 kernel {major}.{minor} has no BPF identity lane"
            ));
        }
        if (major, minor) < (6, 8) {
            Ok(OverlayLane::A)
        } else {
            Ok(OverlayLane::B)
        }
    }

    fn detect() -> Result<Self, String> {
        let release = std::fs::read_to_string("/proc/sys/kernel/osrelease")
            .map_err(|error| format!("OVERLAY-PREFLIGHT kernel-release: {error}"))?;
        Self::of_release(&release)
    }
}

/// Named-precondition gate: root (mounts), loop, mkfs.ext4, the overlay
/// module and the map_files capability. Any miss FAILS with its name;
/// nothing here ever skips.
fn overlay_preflight() -> Result<(), String> {
    if unsafe { libc::geteuid() } != 0 {
        return Err("OVERLAY-PREFLIGHT root: overlay mounts and map_files need root".into());
    }
    if std::fs::metadata("/dev/loop-control").is_err() {
        return Err("OVERLAY-PREFLIGHT loop: /dev/loop-control is missing".into());
    }
    if !mkfs_ext4_present() {
        return Err("OVERLAY-PREFLIGHT mkfs.ext4: no mkfs.ext4 on PATH".into());
    }
    let filesystems = std::fs::read_to_string("/proc/filesystems")
        .map_err(|error| format!("OVERLAY-PREFLIGHT overlay: /proc/filesystems: {error}"))?;
    if !filesystems.lines().any(|line| line.ends_with("overlay")) {
        return Err("OVERLAY-PREFLIGHT overlay: overlayfs not in /proc/filesystems".into());
    }
    probe_map_files_capability()
}

fn mkfs_ext4_present() -> bool {
    std::env::var_os("PATH").is_some_and(|paths| {
        std::env::split_paths(&paths).any(|dir| dir.join("mkfs.ext4").is_file())
    })
}

/// Open one of this process's own file-map map_files entries: without
/// the capability this fails EPERM/EACCES and no range proof is
/// possible. Anonymous and bracket mappings have no entries, so only
/// real file lines count as attempts.
fn probe_map_files_capability() -> Result<(), String> {
    let maps = std::fs::read_to_string("/proc/self/maps")
        .map_err(|error| format!("OVERLAY-PREFLIGHT map_files: /proc/self/maps: {error}"))?;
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
                    // A mapping that vanished mid-scan proves nothing;
                    // try the next file line.
                    Kind::NotFound => continue,
                    _ => {
                        return Err(format!("OVERLAY-PREFLIGHT map_files: {entry}: {error}"));
                    }
                }
            }
            Err(error) => {
                return Err(format!("OVERLAY-PREFLIGHT map_files: {entry}: {error}"));
            }
        }
    }
    Err(format!(
        "OVERLAY-PREFLIGHT map_files: no provable file mapping found ({tried} tried)"
    ))
}

/// Overlay xino mode under test: distinct-filesystem layers with xino
/// forced on or off, or the same-filesystem qualification row (all
/// layers on one loop ext4, no xino option — the usual container
/// layout, expected to behave like xino on).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum XinoMode {
    On,
    Off,
    SameFs,
}

/// One mounted overlay merge; unmounted (lazily if busy) on drop.
/// Always dropped before the loop layers (locals drop before the
/// fixture that owns them, fields in order).
struct MergedMount {
    mountpoint: std::path::PathBuf,
}

impl Drop for MergedMount {
    fn drop(&mut self) {
        let unmounted = std::process::Command::new("umount")
            .arg(&self.mountpoint)
            .status()
            .is_ok_and(|status| status.success());
        if !unmounted {
            let _ = std::process::Command::new("umount")
                .arg("-l")
                .arg(&self.mountpoint)
                .status();
        }
    }
}

/// Two fresh loop ext4 layers (distinct filesystems, so xino changes
/// something) or one (same-fs mode), with the primary merged mount.
/// Upper/work dirs live on the upper layer; second mounts reuse the
/// same lower through fresh upper/work subdirs.
struct OverlayFixture {
    merged: MergedMount,
    lower: Ext4Loop,
    upper: Option<Ext4Loop>,
    mode: XinoMode,
}

impl OverlayFixture {
    /// Mount one overlay: fresh loop ext4 layers (two, or one for
    /// same-fs), lower/upper/work subdirs, and the merged mount under
    /// `root`. Fails closed with the failed step named.
    fn mount(root: &std::path::Path, xino: XinoMode) -> Result<Self, String> {
        Self::mount_with_extra(root, xino, "")
    }

    /// [`mount`](Self::mount) with one extra mount option appended
    /// verbatim (for example `,metacopy=on`): the metacopy row mounts
    /// the same layers with metadata-only copy-up.
    fn mount_with_extra(
        root: &std::path::Path,
        xino: XinoMode,
        extra: &str,
    ) -> Result<Self, String> {
        let lower = Ext4Loop::new();
        let upper = match xino {
            XinoMode::SameFs => None,
            XinoMode::On | XinoMode::Off => Some(Ext4Loop::new()),
        };
        let fixture = Self {
            merged: MergedMount {
                mountpoint: root.join("merged1"),
            },
            lower,
            upper,
            mode: xino,
        };
        let lowerdir = fixture.lowerdir();
        let upperdir = fixture.upper_base().join("upper1");
        let workdir = fixture.upper_base().join("work1");
        for dir in [&lowerdir, &upperdir, &workdir, &fixture.merged.mountpoint] {
            std::fs::create_dir_all(dir)
                .map_err(|error| format!("overlay mkdir {}: {error}", dir.display()))?;
        }
        let opts = format!(
            "lowerdir={},upperdir={},workdir={}{}{}",
            lowerdir.display(),
            upperdir.display(),
            workdir.display(),
            fixture.xino_opt(),
            extra
        );
        mount_overlay(&opts, &fixture.merged.mountpoint)?;
        Ok(fixture)
    }

    /// A second merged mount over the SAME lower with fresh upper/work
    /// (the two-mounts row): a distinct overlay s_dev over the same
    /// backing files.
    fn mount_second(&self, root: &std::path::Path, tag: &str) -> Result<MergedMount, String> {
        let upperdir = self.upper_base().join(format!("upper{tag}"));
        let workdir = self.upper_base().join(format!("work{tag}"));
        let mountpoint = root.join(format!("merged{tag}"));
        for dir in [&upperdir, &workdir, &mountpoint] {
            std::fs::create_dir_all(dir)
                .map_err(|error| format!("overlay mkdir {}: {error}", dir.display()))?;
        }
        let opts = format!(
            "lowerdir={},upperdir={},workdir={}{}",
            self.lowerdir().display(),
            upperdir.display(),
            workdir.display(),
            self.xino_opt()
        );
        mount_overlay(&opts, &mountpoint)?;
        Ok(MergedMount { mountpoint })
    }

    fn xino_opt(&self) -> &'static str {
        match self.mode {
            XinoMode::On => ",xino=on",
            XinoMode::Off => ",xino=off",
            XinoMode::SameFs => "",
        }
    }

    fn upper_base(&self) -> std::path::PathBuf {
        self.upper
            .as_ref()
            .map_or_else(|| self.lower.mount.clone(), |fs| fs.mount.clone())
    }

    fn lowerdir(&self) -> std::path::PathBuf {
        self.lower.mount.join("lower")
    }

    fn lower_path(&self, name: &str) -> std::path::PathBuf {
        self.lowerdir().join(name)
    }

    fn upper_path(&self, name: &str) -> std::path::PathBuf {
        self.upper_base().join("upper1").join(name)
    }

    fn merged_path(&self, name: &str) -> std::path::PathBuf {
        self.merged.mountpoint.join(name)
    }

    /// The N3 stat verdict on a lower-layer non-directory seen through
    /// the primary merge: effective when its st_dev equals the merge
    /// root's (distinct-fs layers), off when it reports another
    /// (pseudo) device. Fails when the observed mode contradicts the
    /// requested one; same-fs only records alongside xino_auto.
    fn xino_verdict(&self, lower_name: &str) -> Result<(bool, String), String> {
        use std::os::unix::fs::MetadataExt as _;
        let through = std::fs::metadata(self.merged_path(lower_name))
            .map_err(|error| format!("overlay xino stat {lower_name}: {error}"))?;
        let root = std::fs::metadata(&self.merged.mountpoint)
            .map_err(|error| format!("overlay xino stat merge root: {error}"))?;
        let effective = through.dev() == root.dev();
        match self.mode {
            XinoMode::On if !effective => {
                return Err(format!(
                    "overlay xino: requested on but stat reports pseudo device {} (root {})",
                    through.dev(),
                    root.dev()
                ));
            }
            XinoMode::Off if effective => {
                return Err(format!(
                    "overlay xino: requested off but stat reports the merge device {}",
                    root.dev()
                ));
            }
            XinoMode::On | XinoMode::Off | XinoMode::SameFs => {}
        }
        let auto = std::fs::read_to_string("/sys/module/overlay/parameters/xino_auto")
            .map(|text| text.trim().to_string())
            .unwrap_or_else(|_| "missing".to_string());
        Ok((effective, auto))
    }
}

fn mount_overlay(opts: &str, mountpoint: &std::path::Path) -> Result<(), String> {
    let status = std::process::Command::new("mount")
        .args(["-t", "overlay", "-o", opts])
        .arg("overlay")
        .arg(mountpoint)
        .status()
        .map_err(|error| format!("overlay mount: mount(8) is required: {error}"))?;
    if !status.success() {
        return Err(format!("overlay mount -o {opts}: {status}"));
    }
    // Prove the mount really is overlayfs: a misconfigured mountpoint
    // (a stale mount, the wrong fstype) fails here instead of running
    // the cell against the wrong filesystem.
    let magic = statfs_magic(&mountpoint.to_string_lossy())?;
    if magic != p11scope_manifest::identity::OVERLAYFS_SUPER_MAGIC {
        return Err(format!(
            "overlay mount {} is not overlayfs (statfs magic {magic:#x})",
            mountpoint.display()
        ));
    }
    Ok(())
}

/// Ground truth recorded per side and leg: the rendered maps line, the
/// map_files stat and statfs magic, the held fd's fstat, the stat-based
/// xino verdict, and whether map_files shows the backing file (the N4
/// identity-key branch input).
#[derive(Clone)]
struct OverlayTruth {
    maps_line: String,
    map_files_dev: u64,
    map_files_ino: u64,
    statfs_magic: u64,
    held_fstat: (u64, u64),
    xino_effective: bool,
    xino_auto: String,
    map_files_backing: bool,
    /// xino-off × post-copy-up only: whether consecutive map_files stats
    /// agree (non-persistent st_ino makes the userspace edge follow
    /// recorded truth instead of a fixed shape).
    xino_off_copy_up_stable: Option<bool>,
}

impl OverlayTruth {
    /// The maps key of the recorded line, parsed with the production
    /// parser (a line that refuses to parse fails the row, never joins
    /// by luck).
    fn maps_key(&self) -> ObjectKey {
        let entries = p11scope_manifest::maps::parse_maps(self.maps_line.as_bytes())
            .expect("recorded maps line parses");
        assert_eq!(entries.len(), 1, "one recorded line");
        ObjectKey::of(&entries[0])
    }

    fn map_files_identity(&self) -> FileIdentity {
        FileIdentity {
            dev: self.map_files_dev,
            ino: self.map_files_ino,
        }
    }
}

/// Record ground truth for one mapped range of `pid`: the actual
/// /proc/<pid>/maps line, the map_files stat plus statfs magic, the
/// held fd's fstat, and whether map_files is stat-equal to the side's
/// backing file. `xino` carries the fixture-level N3 verdict.
#[allow(clippy::too_many_arguments)]
fn record_truth(
    pid: u32,
    range: (u64, u64),
    held: &std::fs::File,
    backing_path: &std::path::Path,
    xino: (bool, String),
    stable: Option<bool>,
) -> Result<OverlayTruth, String> {
    use std::os::unix::fs::MetadataExt as _;
    let maps = std::fs::read_to_string(format!("/proc/{pid}/maps"))
        .map_err(|error| format!("overlay truth maps {pid}: {error}"))?;
    let prefix = format!("{:x}-{:x} ", range.0, range.1);
    let maps_line = maps
        .lines()
        .find(|line| line.starts_with(&prefix))
        .ok_or_else(|| format!("overlay truth: no maps line for {prefix:?} of {pid}"))?
        .to_string();
    let entry = format!("/proc/{pid}/map_files/{:x}-{:x}", range.0, range.1);
    let stat = std::fs::metadata(&entry)
        .map_err(|error| format!("overlay truth map_files {entry}: {error}"))?;
    let magic = statfs_magic(&entry)?;
    let fstat = held
        .metadata()
        .map_err(|error| format!("overlay truth held fstat: {error}"))?;
    let backing = std::fs::metadata(backing_path)
        .map_err(|error| format!("overlay truth backing {}: {error}", backing_path.display()))?;
    Ok(OverlayTruth {
        maps_line,
        map_files_dev: stat.dev(),
        map_files_ino: stat.ino(),
        statfs_magic: magic,
        held_fstat: (fstat.dev(), fstat.ino()),
        xino_effective: xino.0,
        xino_auto: xino.1,
        map_files_backing: stat.dev() == backing.dev() && stat.ino() == backing.ino(),
        xino_off_copy_up_stable: stable,
    })
}

fn statfs_magic(path: &str) -> Result<u64, String> {
    let mut stat = std::mem::MaybeUninit::<libc::statfs>::uninit();
    let c_path =
        std::ffi::CString::new(path).map_err(|error| format!("overlay statfs path: {error}"))?;
    // SAFETY: a valid path with a writable buffer, read only on success.
    if unsafe { libc::statfs(c_path.as_ptr(), stat.as_mut_ptr()) } != 0 {
        return Err(format!(
            "overlay statfs {path}: {}",
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: initialized by the successful statfs.
    // `f_type` is signed on glibc and unsigned on musl; the magic fits both.
    #[allow(clippy::unnecessary_cast)]
    Ok(unsafe { stat.assume_init().f_type } as u64 & 0xffff_ffff)
}

/// One-line ground-truth summary for the verdict log: rendering,
/// statfs magic, the xino verdict and the held fstat.
fn truth_verdict(truth: &OverlayTruth) -> String {
    format!(
        "backing={} magic={:#x} xino={} auto={} held={:?} mapfiles=({},{})",
        truth.map_files_backing,
        truth.statfs_magic,
        truth.xino_effective,
        truth.xino_auto,
        truth.held_fstat,
        truth.map_files_dev,
        truth.map_files_ino,
    )
}

/// Whether consecutive map_files stats of one range agree (the
/// xino-off × post-copy-up expectation input: non-persistent st_ino
/// reads its userspace edge from this instead of a fixed shape).
fn map_files_stable(pid: u32, range: (u64, u64)) -> Result<bool, String> {
    use std::os::unix::fs::MetadataExt as _;
    let entry = format!("/proc/{pid}/map_files/{:x}-{:x}", range.0, range.1);
    let first =
        std::fs::metadata(&entry).map_err(|error| format!("overlay stability {entry}: {error}"))?;
    for _ in 0..4 {
        let next = std::fs::metadata(&entry)
            .map_err(|error| format!("overlay stability {entry}: {error}"))?;
        if (next.dev(), next.ino()) != (first.dev(), first.ino()) {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Both merges of a two-mounts row share one lowerdir: read back from
/// mountinfo (not from the construction call), so the "same backing
/// files" premise behind the zero-false-edges claim is observed.
fn assert_shared_lower(first: &std::path::Path, second: &std::path::Path) -> Result<(), String> {
    fn lower_of(mountpoint: &std::path::Path) -> Result<String, String> {
        let info = std::fs::read_to_string("/proc/self/mountinfo")
            .map_err(|error| format!("overlay mountinfo: {error}"))?;
        for line in info.lines() {
            let fields: Vec<&str> = line.split_whitespace().collect();
            if fields.get(4) != Some(&mountpoint.to_str().unwrap_or("")) {
                continue;
            }
            let options = fields.last().unwrap_or(&"");
            for opt in options.split(',') {
                if let Some(lower) = opt.strip_prefix("lowerdir=") {
                    return Ok(lower.to_string());
                }
            }
            return Err(format!(
                "overlay mountinfo: no lowerdir for {}",
                mountpoint.display()
            ));
        }
        Err(format!(
            "overlay mountinfo: no entry for {}",
            mountpoint.display()
        ))
    }
    let a = lower_of(first)?;
    let b = lower_of(second)?;
    if a != b {
        return Err(format!("two mounts diverge at lowerdir: {a} vs {b}"));
    }
    Ok(())
}

/// Copy a merged file up by writing through the merge, then prove the
/// copy-up happened: the merged bytes changed, the upper file exists
/// and matches the merge, and the lower file is untouched.
fn trigger_copy_up(
    merged: &std::path::Path,
    upper: &std::path::Path,
    lower: &std::path::Path,
) -> Result<(), String> {
    use std::io::Write as _;
    let before =
        std::fs::read(merged).map_err(|error| format!("overlay copy-up read before: {error}"))?;
    {
        let mut writer = std::fs::OpenOptions::new()
            .write(true)
            .open(merged)
            .map_err(|error| format!("overlay copy-up open for write: {error}"))?;
        writer
            .write_all(b"X")
            .map_err(|error| format!("overlay copy-up write: {error}"))?;
    }
    let after =
        std::fs::read(merged).map_err(|error| format!("overlay copy-up read after: {error}"))?;
    if before == after {
        return Err("overlay copy-up wrote nothing observable".into());
    }
    if !upper.exists() {
        return Err(format!(
            "overlay copy-up did not materialize {}",
            upper.display()
        ));
    }
    let still_lower =
        std::fs::read(lower).map_err(|error| format!("overlay copy-up read lower: {error}"))?;
    if still_lower != before {
        return Err("overlay copy-up modified the lower file".into());
    }
    let upper_bytes =
        std::fs::read(upper).map_err(|error| format!("overlay copy-up read upper: {error}"))?;
    if upper_bytes != after {
        return Err("overlay copy-up left the merge behind the upper file".into());
    }
    Ok(())
}

/// Two different files with equal real inode numbers, one per layer:
/// a fixed lower set first, then upper files through the merge until
/// one's upper-filesystem inode lands in the set. Returns the merged
/// names (lower file, upper file).
fn equal_ino_pair(fixture: &OverlayFixture) -> Result<(String, String), String> {
    use std::os::unix::fs::MetadataExt as _;
    let mut lower_inos = BTreeSet::new();
    for i in 0..8u8 {
        let name = format!("cf1_{i}.so");
        std::fs::write(
            fixture.lower_path(&name),
            vec![0xC1u8.wrapping_add(i); 4096],
        )
        .map_err(|error| format!("overlay collision write {name}: {error}"))?;
        let ino = std::fs::metadata(fixture.lower_path(&name))
            .map_err(|error| format!("overlay collision stat {name}: {error}"))?
            .ino();
        lower_inos.insert(ino);
    }
    for i in 0..8u8 {
        let name = format!("cf2_{i}.so");
        std::fs::write(
            fixture.merged_path(&name),
            vec![0xD1u8.wrapping_add(i); 4096],
        )
        .map_err(|error| format!("overlay collision write {name}: {error}"))?;
        // The real upper-filesystem inode, read through the upperdir:
        // the merged stat would show overlay rendering instead.
        let upper = fixture.upper_path(&name);
        if !upper.exists() {
            return Err(format!(
                "overlay collision: {} never landed on the upper layer",
                upper.display()
            ));
        }
        let ino = std::fs::metadata(&upper)
            .map_err(|error| format!("overlay collision stat upper {name}: {error}"))?
            .ino();
        if lower_inos.contains(&ino) {
            let lower_name = (0..8u8)
                .map(|j| format!("cf1_{j}.so"))
                .find(|candidate| {
                    std::fs::metadata(fixture.lower_path(candidate))
                        .is_ok_and(|meta| meta.ino() == ino)
                })
                .ok_or_else(|| "overlay collision: lower match vanished".to_string())?;
            return Ok((lower_name, name));
        }
    }
    Err("overlay collision: no equal-inode pair in eight upper files".into())
}

fn find_line(snapshot: &[MapEntry], range: (u64, u64), perms: [u8; 4]) -> Result<MapEntry, String> {
    snapshot
        .iter()
        .find(|entry| (entry.start, entry.end) == range && entry.permissions == perms)
        .cloned()
        .ok_or_else(|| {
            format!("overlay snapshot: no {perms:?} line for {range:08x?} in {snapshot:?}")
        })
}

/// Pin the held file through the merged path on the anchor key, like
/// production pins a provider (self-mapping probe included).
fn overlay_pin(
    merged: &std::path::Path,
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
    let bytes = std::fs::read(merged).map_err(|error| format!("overlay pin read: {error}"))?;
    let digest = p11scope_manifest::identity::hex(&Sha256::digest(&bytes));
    let pins = real_scan_pin(merged, Some(key), 0, &digest);
    let object = pins.pinned().next().expect("held-file pin").id;
    Ok((pins, object))
}

fn overlay_index(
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

/// What the kernel leg observably did: the fallback ledger (zero for
/// a real kernel proof, AnchorNotInstalled for the identity-key
/// branch), the userspace reads it performed (zero for a real proof
/// and for the identity-key fallback, whose prove set is empty), and
/// the index preconditions (a per-range key exactly off the
/// identity-key branch; validated slots always — anchors install for
/// arena-mapped files on any filesystem).
struct KernelLegEvidence {
    fallback: crate::discovery::kernel_identity::KernelFallbackTotals,
    userspace_reads: usize,
    slots_nonempty: bool,
    per_range_key: bool,
    no_proof_classification: Option<&'static str>,
}

/// The tabled outcome for one overlay row: agreement (edge or
/// no-candidate none), the two allowed divergences, a named-mismatch
/// negative, a zero-demand data-only row, or the N4 identity-key branch
/// (userspace decides alone; the kernel leg proves nothing by
/// construction and the row never flips as kernel parity).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OverlayExpect {
    Parity(bool),
    DivergenceC72(bool, bool),
    DivergenceC73,
    /// The sweep-side no-fallback shape: the kernel leg edges on a real
    /// kernel proof while the userspace leg yields the exact named loss
    /// (no userspace-identity edge for overlay keys).
    DivergenceK2,
    Negative,
    DataOnly,
    IdentityKeyNoProof,
}
