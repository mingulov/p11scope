//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/identity.rs

use super::*;
use crate::discovery::scan::{ScannedEntry, ScannedTable};
use p11scope_manifest::identity::mapping_file_key;

pub(crate) const SHA: &str = "b4e608e4";
/// The inode and the two overlay device numbers a two-container docker run
/// really produced (`102:56317450` and `104:56317450`).
pub(crate) const INODE: u64 = 56_317_450;
pub(crate) const PATH: &str = "/usr/lib/softhsm/libsofthsm2.so";

pub(crate) fn overlay(minor: u64) -> ObjectKey {
    ObjectKey {
        device: Device { major: 0, minor },
        inode: INODE,
    }
}

pub(crate) fn module(key: ObjectKey) -> ScannedModule {
    ScannedModule {
        table_decode_attempted: false,
        key_is_identity: false,
        module_hint: None,
        mapped_identity: None,
        double_loaded: false,
        same_file_loads: 1,
        pre_copy_up: None,
        view: ProcessViewId::for_test(key.device.minor as u32),
        mount_namespace: MountNamespaceId {
            device: 1,
            inode: key.device.minor,
        },
        key,
        path: PATH.into(),
        tables_scan_finished: false,
        tables_decode_stopped: false,
        decoder_abi: Some(ElfAbi::Lp64),
        exports: vec!["C_GetFunctionList".into()],
        tables: vec![ScannedTable {
            version: (2, 40),
            walk: "full",
            entries: vec![ScannedEntry {
                name: "C_Initialize",
                object: key,
                object_path: PATH.into(),
                file_offset: 0x1000,
            }],
            null_entries: vec![],
            unpinned: vec![],
            address: 0x7000,
            file_offset: Some(0),
            live_return: false,
            manifest_supported: false,
            extension_impossible: false,
        }],
        interfaces: vec![],
    }
}

/// A pin set as `pin_scanned_objects` builds it, but written out directly: the
/// two mappings this is about live in two mount namespaces, so reaching this
/// state through the real scan needs two containers. Each entry is
/// `(key, sha256, ctime)`; the pin's inode is the key's, as a real pin's always is.
pub(crate) fn pin_set(entries: &[(ObjectKey, &str, i64)], overlay: bool) -> PinnedObjects {
    let mut result = PinnedObjects::empty();
    for (key, sha, ctime) in entries {
        let mut pins = view_pin(&module(*key), key.device.minor + 1, sha, *ctime, overlay);
        let entry = pins.by_id.pop_first().unwrap().1;
        result.insert_entry(entry, &mut Vec::new());
    }
    result
}

/// A scan pin over a real file: the pin and the mapping's device and
/// inode come from the opened file itself, so retention,
/// `check_unchanged` and the same-kernel-file proof behave as for a real
/// scan pin. `key` overrides the raw maps key (one file seen through an
/// overlay view); `sha256` is the digest the caller asserts for the bytes.
pub(crate) fn real_scan_pin(
    path: &Path,
    key: Option<ObjectKey>,
    mount_id: u64,
    sha256: &str,
) -> PinnedObjects {
    let file = std::fs::File::open(path).unwrap();
    let metadata = file.metadata().unwrap();
    let fd_key = ObjectKey {
        device: Device {
            major: u64::from(libc::major(metadata.dev())),
            minor: u64::from(libc::minor(metadata.dev())),
        },
        inode: metadata.ino(),
    };
    let key = key.unwrap_or(fd_key);
    let path = path.to_str().unwrap();
    let raw = RawObjectInstance::scanned(&module(key), key, path).unwrap();
    let fd_dev = metadata.dev();
    let entry = Entry {
        overlay: is_on(&file, OVERLAYFS_SUPER_MAGIC).unwrap(),
        mapping: MappingFileKey {
            mount_id,
            device_major: fd_key.device.major,
            device_minor: fd_key.device.minor,
            inode: fd_key.inode,
        },
        raw,
        fd_dev,
        pin: pin_of(&file).unwrap(),
        proof: FileProof::new(pin_of(&file).unwrap()),
        kernel: KernelKey::default(),
        file: TableHandle::for_test(Arc::new(file)),
        mapped: None,
        path: path.into(),
        sha256: sha256.into(),
        build_id: None,
        abi: ElfAbi::Lp64,
        exports: Arc::from(Vec::new()),
        function_starts: Arc::from(Vec::new()),
        getter_present: false,
        witness_fault: false,
        pre_copy_up: false,
        names: Default::default(),
        probed_maps_unproven: false,
        probed_maps_key: None,
        last_ok_ns: std::cell::Cell::new(None),
        changed: std::cell::Cell::new(false),
        detected_ns: std::cell::Cell::new(None),
    };
    let mut pins = PinnedObjects::empty();
    pins.insert_entry(entry, &mut Vec::new());
    pins
}

/// A small owned ELF for tests that need a real pinnable object. The
/// test binary itself doubles as one while thin, but once instrumented
/// (coverage) it grows to hundreds of megabytes and every pin of it
/// pays a whole-file hash — so fast pinnable-object fixtures use this
/// instead. Built once per process and shared: pins from different
/// calls merge exactly like pins of one file. The file is gcc-built,
/// never instrumented, and asserted small, so it stays fast under any
/// test profile.
pub(crate) fn small_owned_object() -> &'static Path {
    static OBJECT: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    OBJECT
        .get_or_init(|| {
            let dir = tempfile::tempdir().unwrap();
            let source = dir.path().join("small-owned-object.c");
            let path = dir.path().join("small-owned-object.so");
            std::fs::write(
                &source,
                "const char p11scope_small_owned_marker[] = \"SMALL-OWNED-0001\";\n\
                 int p11scope_small_owned_entry(void) { return 0; }\n",
            )
            .unwrap();
            assert!(
                std::process::Command::new("gcc")
                    .args(["-shared", "-fPIC", "-o"])
                    .arg(&path)
                    .arg(&source)
                    .status()
                    .unwrap()
                    .success(),
                "the small owned fixture must compile"
            );
            let len = std::fs::metadata(&path).unwrap().len();
            assert!(
                len < 64 * 1024 * 1024,
                "the small owned fixture must stay small: {len} bytes"
            );
            dir.keep().join("small-owned-object.so")
        })
        .as_path()
}

/// A large owned ELF for tests needing many distinct executable
/// function starts (c1b admission twins with hundreds of endpoints).
/// Like [`small_owned_object`] but with 3,000 tiny `STT_FUNC` bodies
/// in one executable LOAD: gcc-built, never instrumented, cached per
/// process. Offsets derived from its proof list are genuine
/// `STT_FUNC`/FDE starts in a `PF_X` segment, never fabricated
/// `0x1000 + i * 8`.
pub(crate) fn large_owned_object() -> &'static Path {
    static OBJECT: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    OBJECT
        .get_or_init(|| {
            const COUNT: usize = 3000;
            let dir = tempfile::tempdir().unwrap();
            let source = dir.path().join("large-owned-object.c");
            let path = dir.path().join("large-owned-object.so");
            let mut text = String::with_capacity(COUNT * 64);
            for i in 0..COUNT {
                use std::fmt::Write as _;
                writeln!(text, "int p11scope_many_{i:04}(void) {{ return {i}; }}").unwrap();
            }
            std::fs::write(&source, text).unwrap();
            assert!(
                std::process::Command::new("gcc")
                    .args(["-shared", "-fPIC", "-o"])
                    .arg(&path)
                    .arg(&source)
                    .status()
                    .unwrap()
                    .success(),
                "the large owned fixture must compile"
            );
            let len = std::fs::metadata(&path).unwrap().len();
            assert!(
                len < 64 * 1024 * 1024,
                "the large owned fixture must stay small: {len} bytes"
            );
            dir.keep().join("large-owned-object.so")
        })
        .as_path()
}

/// A scan module over [`small_owned_object`]: the shape
/// `mapped_object` builds for a real mapping (empty scan facts, no
/// mapped identity), keyed by the fixture's own maps key so pinning it
/// exercises the real open/identity path.
pub(crate) fn small_owned_module(view: &ProcessView) -> ScannedModule {
    owned_module_at(view, small_owned_object())
}

/// The library file at `path` as a scan of `view` finds it.
pub(crate) fn owned_module_at(view: &ProcessView, path: &Path) -> ScannedModule {
    let file = open_object(path).unwrap();
    let mapping = mapping_file_key(&file).unwrap();
    let key = ObjectKey {
        device: Device {
            major: mapping.device_major,
            minor: mapping.device_minor,
        },
        inode: mapping.inode,
    };
    ScannedModule {
        table_decode_attempted: false,
        key_is_identity: false,
        module_hint: None,
        mapped_identity: None,
        double_loaded: false,
        same_file_loads: 1,
        pre_copy_up: None,
        view: view.id(),
        mount_namespace: view.mount_namespace(),
        key,
        path: path.display().to_string(),
        tables_scan_finished: false,
        tables_decode_stopped: false,
        decoder_abi: None,
        exports: Vec::new(),
        tables: Vec::new(),
        interfaces: Vec::new(),
    }
}

/// Objects opened through a container's overlay mount — the shape this is about.
pub(crate) fn pins(entries: &[(ObjectKey, &str, i64)]) -> PinnedObjects {
    pin_set(entries, true)
}

pub(crate) fn view_pin(
    module: &ScannedModule,
    mapping_mount_id: u64,
    sha256: &str,
    ctime: i64,
    overlay: bool,
) -> PinnedObjects {
    let raw = RawObjectInstance::scanned(module, module.key, &module.path).unwrap();
    let file = TableHandle::for_test(Arc::new(std::fs::File::open("/dev/null").unwrap()));
    let fd_dev = file.metadata().unwrap().dev();
    let entry = Entry {
        mapping: MappingFileKey {
            mount_id: mapping_mount_id,
            device_major: module.key.device.major,
            device_minor: module.key.device.minor,
            inode: module.key.inode,
        },
        raw,
        fd_dev,
        file,
        mapped: None,
        pin: Pin::from_parts(module.key.inode, 4096, (ctime, 7)),
        proof: FileProof::new(Pin::from_parts(module.key.inode, 4096, (ctime, 7))),
        kernel: KernelKey::default(),
        path: module.path.clone(),
        sha256: sha256.into(),
        build_id: None,
        abi: ElfAbi::Lp64,
        exports: Arc::from(Vec::new()),
        function_starts: Arc::from(Vec::new()),
        getter_present: false,
        witness_fault: false,
        overlay,
        pre_copy_up: module.pre_copy_up.is_some(),
        names: Default::default(),
        probed_maps_unproven: false,
        probed_maps_key: None,
        last_ok_ns: std::cell::Cell::new(None),
        changed: std::cell::Cell::new(false),
        detected_ns: std::cell::Cell::new(None),
    };
    let mut pins = PinnedObjects::empty();
    pins.insert_entry(entry, &mut Vec::new());
    pins
}

/// A real file on a real filesystem for backing fixtures. Each name is a
/// distinct kernel file; every file carries identical bytes (the
/// btrfs-clone shape), so only the kernel file separates same-key fixtures.
pub(crate) fn backing_file(dir: &tempfile::TempDir, name: &str) -> Arc<std::fs::File> {
    let path = dir.path().join(name);
    std::fs::write(&path, "p11scope-fixture:shared-provider-bytes").unwrap();
    Arc::new(std::fs::File::open(&path).unwrap())
}

/// Re-backs every entry in `pins` with `file`, keeping the forged
/// pin/mapping/sha. Fixtures sharing `/dev/null` are one kernel file; tests
/// forging a genuine collision or a distinct overlay instance must re-back
/// with distinct real files instead. The pin-time device follows the new
/// backing file, as `Entry::new` would record it.
pub(crate) fn reback(pins: &mut PinnedObjects, file: &Arc<std::fs::File>) {
    let fd_dev = file.metadata().unwrap().dev();
    for entry in pins.by_id.values_mut() {
        entry.file = TableHandle::for_test(Arc::clone(file));
        entry.fd_dev = fd_dev;
    }
}

/// Pins every entry as its opened file is now, so that it counts as unchanged.
pub(crate) fn pin_as_opened(pins: &mut PinnedObjects) {
    for entry in pins.by_id.values_mut() {
        entry.repin();
    }
}

/// Marks the single entry of a one-object pin set as a
/// witness-proven pre-copy-up observation, re-filing its raw.
pub(crate) fn mark_pre_copy_up(pins: &mut PinnedObjects) {
    let (mut raw, id) = pins.raw_to_id.pop_first().expect("one raw to mark");
    raw.pre_copy_up = true;
    let entry = pins.by_id.get_mut(&id).expect("entry for the raw");
    entry.raw.pre_copy_up = true;
    entry.pre_copy_up = true;
    pins.raw_to_id.insert(raw, id);
}

/// Re-paths the single entry of a one-object pin set under `path`
/// (normalized), re-filing its raw. The fd still opens the forged
/// file; only the published path changes — the copy-up shape, where
/// both sides file under the merge path.
pub(crate) fn repath_single_pin(pins: &mut PinnedObjects, path: &str) {
    let normalized = super::normalize_target_path(path).expect("absolute fixture path");
    let (mut raw, id) = pins.raw_to_id.pop_first().expect("one raw to re-path");
    raw.path = normalized.clone();
    let entry = pins.by_id.get_mut(&id).expect("entry for the raw");
    entry.raw.path = normalized.clone();
    entry.path = normalized;
    pins.raw_to_id.insert(raw, id);
}

/// Records the object an open `fd` names, so a later check can prove
/// the descriptor was closed without depending on the number staying
/// free: parallel tests in the same process reuse fd numbers
/// immediately, so `fcntl(fd, F_GETFD) == -1` after a drop is a race.
/// Panics when `fd` is not open; call before the close/drop.
pub(crate) fn record_open_fd(fd: std::os::fd::RawFd) -> (u64, u64) {
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: fstat only reads; `fd` is open by contract.
    assert_eq!(
        unsafe { libc::fstat(fd, &mut stat) },
        0,
        "record_open_fd needs an open fd, got {fd}"
    );
    (stat.st_dev as u64, stat.st_ino as u64)
}

/// Proves `fd` was closed after `record_open_fd`: the number is either
/// free (fstat fails EBADF) or names a different object. Panics when
/// the number still names the recorded object, which is exactly the
/// skipped-close shape.
///
/// Sound only while no other live object shares the recorded
/// (st_dev, st_ino): record a unique object, e.g. a pinned
/// `NamedTempFile` whose live link keeps its inode from being
/// recycled. Never use this for pidfds: every pidfd to one pid
/// shares one identity (see `PidfdClosureWitness`).
pub(crate) fn assert_fd_closed(fd: std::os::fd::RawFd, recorded: (u64, u64)) {
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: fstat only reads; `fd` may be closed or reused by now.
    if unsafe { libc::fstat(fd, &mut stat) } != 0 {
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::EBADF),
            "fstat on fd {fd} failed without EBADF"
        );
        return;
    }
    assert_ne!(
        (stat.st_dev as u64, stat.st_ino as u64),
        recorded,
        "fd {fd} still names the recorded object; the close was skipped"
    );
}

/// Proves a pidfd was closed without depending on the number staying
/// free. Every pidfd to one pid shares one (st_dev, st_ino), so
/// `assert_fd_closed` cannot tell the original from another test's
/// pidfd to the same process; instead this holds a duplicate of the
/// same open file description and compares with `kcmp KCMP_FILE`
/// (same-process, needs no privilege): afterwards the number is
/// either free (EBADF) or names a different description.
pub(crate) struct PidfdClosureWitness {
    fd: std::os::fd::RawFd,
    witness: std::os::fd::OwnedFd,
}

impl PidfdClosureWitness {
    /// Duplicates `fd` as the comparison witness; the dup succeeding
    /// proves `fd` is open. Call before the close/drop.
    pub(crate) fn record(fd: std::os::fd::BorrowedFd<'_>) -> Self {
        use std::os::fd::AsRawFd as _;
        let raw = fd.as_raw_fd();
        let witness = fd
            .try_clone_to_owned()
            .expect("witness dup needs an open fd");
        Self { fd: raw, witness }
    }

    /// Proves the recorded pidfd was closed: panics when the number
    /// still names the same open file description (the skipped-close
    /// shape), or when the probe itself fails.
    pub(crate) fn assert_closed(&self) {
        use std::os::fd::AsRawFd as _;
        const KCMP_FILE: libc::c_long = 0;
        let pid = std::process::id() as libc::c_long;
        // SAFETY: a pure same-process comparison; sends nothing.
        let compared = unsafe {
            libc::syscall(
                libc::SYS_kcmp,
                pid,
                pid,
                KCMP_FILE,
                self.fd as libc::c_long,
                self.witness.as_raw_fd() as libc::c_long,
            )
        };
        assert_ne!(
            compared, 0,
            "fd {} still names the same open file description; the close was skipped",
            self.fd
        );
        if compared < 0 {
            assert_eq!(
                std::io::Error::last_os_error().raw_os_error(),
                Some(libc::EBADF),
                "the kcmp probe itself failed"
            );
        }
        // compared > 0: the number now names a different open file
        // description, so the recorded pidfd was closed.
    }
}

/// Attaches the scan-time ownership a `real_scan_pin` + `absorb` fixture
/// bypasses: the view's `ownership.pins` entry and its `raw_ownership`
/// row. Runs exactly the two inserts `record_scanned_candidate` performs
/// for an accepted entry; panics when the key/path names no pinned raw.
pub(crate) fn record_scan_ownership(
    pins: &mut PinnedObjects,
    view: ProcessViewId,
    key: ObjectKey,
    path: &str,
) {
    let normalized = super::normalize_target_path(path).expect("test ownership path normalizes");
    let (raw, id) = pins
        .raw_to_id
        .iter()
        .find(|(raw, _)| raw.key == key && raw.path == normalized)
        .map(|(raw, id)| (raw.clone(), *id))
        .expect("test key/path names a pinned raw");
    pins.ownership.entry(view).or_default().pins.push(id);
    pins.raw_ownership.entry(view).or_default().file_fresh(raw);
}

/// Files a refused observation for `view` under `key`: the
/// `record_scanned_candidate` refusal arm through a refusing
/// cause. The view's own raw stays unfiled (a refusal proves
/// nothing), so the key's other raws and pins are untouched.
pub(crate) fn record_refusal(
    pins: &mut PinnedObjects,
    view: ProcessViewId,
    module: &ScannedModule,
    key: ObjectKey,
    path: &str,
    reason: &str,
) -> Vec<Skipped> {
    let raw =
        super::RawObjectInstance::scanned(module, key, path).expect("test refusal raw builds");
    let mut skipped = Vec::new();
    super::record_scanned_candidate(
        pins,
        view,
        raw,
        Err(PinOutcome::Unproven {
            cause: UnprovenCause::OpenFailed,
            reason: reason.to_string(),
        }),
        &mut skipped,
        false,
    );
    skipped
}

/// Owns every pinned raw under its key-derived view (fixture keys
/// encode their view in device.minor, see `module()`): the
/// `raw_ownership` rows `record_scanned_candidate` would have
/// filed had each raw pinned under its own view's scan. For
/// fixtures whose binding views differ from the key-derived
/// views, prefer the explicit `own_all_raws_under`.
pub(crate) fn own_all_raws(pins: &mut PinnedObjects) {
    let raws: Vec<_> = pins.raw_to_id.keys().cloned().collect();
    for raw in raws {
        let view = ProcessViewId::for_test(raw.key.device.minor as u32);
        pins.raw_ownership.entry(view).or_default().file_fresh(raw);
    }
}

/// Owns every pinned raw under `view`: the `raw_ownership` rows a
/// scan of that view would have filed. Raw rows only, like
/// `own_all_raws` — pin claims stay exactly as staged.
pub(crate) fn own_all_raws_under(pins: &mut PinnedObjects, view: ProcessViewId) {
    let raws: Vec<_> = pins.raw_to_id.keys().cloned().collect();
    for raw in raws {
        pins.raw_ownership.entry(view).or_default().file_fresh(raw);
    }
}

/// The mount both halves of a forged pre-6.8 split resolve in: the scan
/// pin and the manifest pin are one file in one mount namespace, so their
/// mappings agree exactly.
const SPLIT_MOUNT_ID: u64 = 7;

/// A scan pin for a pre-6.8 overlayfs split: filed under the maps/backing
/// key while the opened fd resolves to the overlay key — the shape
/// `pin_scanned_object` accepts via the self-mapping probe.
pub(crate) fn split_scan_pin(
    maps_key: ObjectKey,
    fd_key: ObjectKey,
    sha256: &str,
    ctime: i64,
) -> PinnedObjects {
    let modelled = module(maps_key);
    let raw = RawObjectInstance::scanned(&modelled, modelled.key, &modelled.path).unwrap();
    let file = TableHandle::for_test(Arc::new(std::fs::File::open("/dev/null").unwrap()));
    let fd_dev = file.metadata().unwrap().dev();
    let entry = Entry {
        mapping: MappingFileKey {
            mount_id: SPLIT_MOUNT_ID,
            device_major: fd_key.device.major,
            device_minor: fd_key.device.minor,
            inode: fd_key.inode,
        },
        raw,
        fd_dev,
        file,
        mapped: None,
        pin: Pin::from_parts(INODE, 4096, (ctime, 7)),
        proof: FileProof::new(Pin::from_parts(INODE, 4096, (ctime, 7))),
        kernel: KernelKey::default(),
        path: modelled.path.clone(),
        sha256: sha256.into(),
        build_id: None,
        abi: ElfAbi::Lp64,
        exports: Arc::from(Vec::new()),
        function_starts: Arc::from(Vec::new()),
        getter_present: false,
        witness_fault: false,
        overlay: true,
        pre_copy_up: false,
        names: Default::default(),
        probed_maps_unproven: false,
        probed_maps_key: None,
        last_ok_ns: std::cell::Cell::new(None),
        changed: std::cell::Cell::new(false),
        detected_ns: std::cell::Cell::new(None),
    };
    let mut pins = PinnedObjects::empty();
    pins.insert_entry(entry, &mut Vec::new());
    pins
}

/// A manifest pin as `pin_manifest_objects` files it: under the opened
/// fd's key, with the same mapping, pin and digest as its scan pin.
pub(crate) fn manifest_pin(fd_key: ObjectKey, sha256: &str, ctime: i64) -> PinnedObjects {
    let raw = RawObjectInstance::manifest(fd_key, PATH.to_string()).unwrap();
    let file = TableHandle::for_test(Arc::new(std::fs::File::open("/dev/null").unwrap()));
    let fd_dev = file.metadata().unwrap().dev();
    let entry = Entry {
        mapping: MappingFileKey {
            mount_id: SPLIT_MOUNT_ID,
            device_major: fd_key.device.major,
            device_minor: fd_key.device.minor,
            inode: fd_key.inode,
        },
        raw,
        fd_dev,
        file,
        mapped: None,
        pin: Pin::from_parts(INODE, 4096, (ctime, 7)),
        proof: FileProof::new(Pin::from_parts(INODE, 4096, (ctime, 7))),
        kernel: KernelKey::default(),
        path: PATH.into(),
        sha256: sha256.into(),
        build_id: None,
        abi: ElfAbi::Lp64,
        exports: Arc::from(Vec::new()),
        function_starts: Arc::from(Vec::new()),
        getter_present: false,
        witness_fault: false,
        overlay: true,
        pre_copy_up: false,
        names: Default::default(),
        probed_maps_unproven: false,
        probed_maps_key: None,
        last_ok_ns: std::cell::Cell::new(None),
        changed: std::cell::Cell::new(false),
        detected_ns: std::cell::Cell::new(None),
    };
    let mut pins = PinnedObjects::empty();
    pins.insert_entry(entry, &mut Vec::new());
    pins
}

/// A pre-arm pin as `pin_prearm_objects` files it: under the opened
/// fd's key, with the same mapping, pin and digest as its scan pin. The
/// pin's inode is the key's, as a real pin's always is.
/// [`prearm_pin`] on a plain (non-overlay) filesystem: the
/// same-file rotation fixtures. `prearm_pin` forges an overlayfs open,
/// which is the copy-up shape a rotation must refuse.
pub(crate) fn plain_prearm_pin(fd_key: ObjectKey, sha256: &str, ctime: i64) -> PinnedObjects {
    let mut pins = prearm_pin(fd_key, sha256, ctime);
    for entry in pins.by_id.values_mut() {
        entry.overlay = false;
    }
    pins
}

pub(crate) fn prearm_pin(fd_key: ObjectKey, sha256: &str, ctime: i64) -> PinnedObjects {
    let raw = RawObjectInstance::prearm(fd_key, PATH.to_string()).unwrap();
    let file = TableHandle::for_test(Arc::new(std::fs::File::open("/dev/null").unwrap()));
    let fd_dev = file.metadata().unwrap().dev();
    let entry = Entry {
        mapping: MappingFileKey {
            mount_id: SPLIT_MOUNT_ID,
            device_major: fd_key.device.major,
            device_minor: fd_key.device.minor,
            inode: fd_key.inode,
        },
        raw,
        fd_dev,
        file,
        mapped: None,
        pin: Pin::from_parts(fd_key.inode, 4096, (ctime, 7)),
        proof: FileProof::new(Pin::from_parts(fd_key.inode, 4096, (ctime, 7))),
        kernel: KernelKey::default(),
        path: PATH.into(),
        sha256: sha256.into(),
        build_id: None,
        abi: ElfAbi::Lp64,
        exports: Arc::from(Vec::new()),
        function_starts: Arc::from(Vec::new()),
        getter_present: false,
        witness_fault: false,
        overlay: true,
        pre_copy_up: false,
        names: Default::default(),
        probed_maps_unproven: false,
        probed_maps_key: None,
        last_ok_ns: std::cell::Cell::new(None),
        changed: std::cell::Cell::new(false),
        detected_ns: std::cell::Cell::new(None),
    };
    let mut pins = PinnedObjects::empty();
    pins.insert_entry(entry, &mut Vec::new());
    pins
}

/// A pre-arm pin for a pre-6.8 overlayfs split: filed under the opened
/// fd's overlay key while carrying the pin-time probe's maps/backing
/// rendering — the shape `pin_prearm_objects` records through the
/// self-mapping probe when the kernel splits the two.
pub(crate) fn split_prearm_pin(
    fd_key: ObjectKey,
    maps_key: ObjectKey,
    sha256: &str,
    ctime: i64,
) -> PinnedObjects {
    let mut pins = prearm_pin(fd_key, sha256, ctime);
    for entry in pins.by_id.values_mut() {
        entry.probed_maps_key = Some(maps_key);
    }
    pins
}

/// Records what the self-mapping probe showed when this object was opened.
pub(crate) fn prove_maps_key(pins: &mut PinnedObjects, id: PinnedObjectId, key: ObjectKey) {
    pins.by_id.get_mut(&id).unwrap().probed_maps_key = Some(key);
}

/// Re-points every entry's mount-resolved mapping at `key` in the
/// forged split mount: two pre-arm spellings of one file resolving
/// in one mount, so only the filed key separates them.
pub(crate) fn remap_to_key(pins: &mut PinnedObjects, key: ObjectKey) {
    for entry in pins.by_id.values_mut() {
        entry.mapping = MappingFileKey {
            mount_id: SPLIT_MOUNT_ID,
            device_major: key.device.major,
            device_minor: key.device.minor,
            inode: key.inode,
        };
    }
}

/// A scripted self-mapping probe: `overlay`/`btrfs` answer the
/// filesystem questions and `key` answers the kernel-rendered maps key,
/// counting consultations. Real overlayfs/btrfs splits are unmountable
/// without privileges, so unit tests script the kernel side.
pub(crate) struct FakeSelfMappingProbe {
    pub(crate) overlay: bool,
    pub(crate) btrfs: bool,
    pub(crate) key: Option<ObjectKey>,
    pub(crate) fail_checks: bool,
    pub(crate) overlay_checks: std::cell::Cell<usize>,
    pub(crate) btrfs_checks: std::cell::Cell<usize>,
    pub(crate) probes: std::cell::Cell<usize>,
}

impl FakeSelfMappingProbe {
    pub(crate) fn new(overlay: bool, key: Option<ObjectKey>) -> Self {
        Self {
            overlay,
            btrfs: false,
            key,
            fail_checks: false,
            overlay_checks: std::cell::Cell::new(0),
            btrfs_checks: std::cell::Cell::new(0),
            probes: std::cell::Cell::new(0),
        }
    }

    pub(crate) fn new_btrfs(key: Option<ObjectKey>) -> Self {
        Self {
            overlay: false,
            btrfs: true,
            key,
            fail_checks: false,
            overlay_checks: std::cell::Cell::new(0),
            btrfs_checks: std::cell::Cell::new(0),
            probes: std::cell::Cell::new(0),
        }
    }

    pub(crate) fn failing_checks(key: Option<ObjectKey>) -> Self {
        Self {
            overlay: false,
            btrfs: false,
            key,
            fail_checks: true,
            overlay_checks: std::cell::Cell::new(0),
            btrfs_checks: std::cell::Cell::new(0),
            probes: std::cell::Cell::new(0),
        }
    }
}

impl super::SelfMappingProbe for FakeSelfMappingProbe {
    fn fd_is_on_overlayfs(&self, _file: &std::fs::File) -> bool {
        self.overlay_checks.set(self.overlay_checks.get() + 1);
        self.overlay
    }

    fn fd_is_on_btrfs(&self, _file: &std::fs::File) -> bool {
        self.btrfs_checks.set(self.btrfs_checks.get() + 1);
        self.btrfs
    }

    fn fd_is_on_overlayfs_checked(&self, file: &std::fs::File) -> Result<bool, String> {
        if self.fail_checks {
            return Err("fstatfs failed: injected".into());
        }
        Ok(self.fd_is_on_overlayfs(file))
    }

    fn fd_is_on_btrfs_checked(&self, file: &std::fs::File) -> Result<bool, String> {
        if self.fail_checks {
            return Err("fstatfs failed: injected".into());
        }
        Ok(self.fd_is_on_btrfs(file))
    }

    fn kernel_maps_key(
        &self,
        _file: &std::fs::File,
        _budget: &mut dyn scopekit_heldfile::ProbeBudget,
    ) -> Option<ObjectKey> {
        self.probes.set(self.probes.get() + 1);
        self.key
    }
}

impl PinnedObjects {
    /// What the kernel says about `other` and the only object here.
    pub(crate) fn is_file_for_test(&self, other: &std::fs::File) -> Result<bool, String> {
        self.by_id
            .values()
            .next()
            .unwrap()
            .is_file_for_kernel(other)
    }
}

/// One real file seen through two container views in `minors` order, folded
/// on an isolated thread (its own scripted kernel answers, no shared names):
/// models a pass whose earlier names did not survive. Each view forges its
/// overlay raw key and mount-resolved mapping (the production two-container
/// shape: same inode, per-container devices); the kernel joins them into
/// one object. Returns the folded single-object pins.
pub(crate) fn folded_two_views_in_order(
    path: &std::path::Path,
    minors: [u64; 2],
    sha256: &str,
) -> PinnedObjects {
    let path = path.to_path_buf();
    let sha256 = sha256.to_string();
    std::thread::Builder::new()
        .spawn(move || {
            let_kernel_say_for_test(ScriptedAnswer::OneFile);
            let ino = {
                use std::os::unix::fs::MetadataExt as _;
                std::fs::metadata(&path).unwrap().ino()
            };
            let mut pins = PinnedObjects::empty();
            for minor in minors.iter() {
                let key = ObjectKey {
                    device: Device {
                        major: 0,
                        minor: *minor,
                    },
                    inode: ino,
                };
                // Stable per view, as one mount is: the order must not leak
                // into the numbers through the mount id.
                let mut one = real_scan_pin(path.as_path(), Some(key), 100 + *minor, &sha256);
                for entry in one.by_id.values_mut() {
                    entry.mapping.device_major = 0;
                    entry.mapping.device_minor = *minor;
                    entry.overlay = true;
                }
                assert!(pins.absorb(one).is_empty());
            }
            let (folded, rows) = fold_same_kernel_files(&mut pins);
            assert_eq!((folded, rows.len(), pins.pinned().count()), (1, 0, 1));
            pins
        })
        .unwrap()
        .join()
        .unwrap()
}

/// The kernel has other numbers for the files than `stat` shows, until the
/// answer is dropped.
pub(crate) fn files_named_by_their_own_numbers() -> impl Drop {
    use std::os::unix::fs::MetadataExt as _;
    super::kernel_key::let_kernel_name_files(|file| {
        let meta = file.metadata().unwrap();
        let key = p11scope_ebpf_common::MemberFileKey {
            dev: meta.dev(),
            ino: meta.ino(),
        };
        Some(super::kernel_key::KernelFile::new(key, 0xef53))
    })
}

/// The container that `minor` stands for ended: nobody uses its names, and the
/// file goes on under another one.
pub(crate) fn end_view(pins: &mut PinnedObjects, minor: u64) {
    pins.raw_to_id
        .retain(|raw, _| raw.key.device.minor != minor);
    fold_same_kernel_files(pins);
}
