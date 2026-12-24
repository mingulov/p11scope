//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: crates/discover/src/main.rs
use super::{
    close_inherited_descriptors_with, collect_proc_fd_snapshot, write_private_atomically_with,
};
use std::io::{Error, ErrorKind};
use std::os::fd::{AsRawFd as _, IntoRawFd as _, RawFd};

/// Review M2: the manifest is never published into a world-writable
/// directory without the sticky bit, where any user could rename or
/// replace it; a sticky shared directory (as `/tmp`) and a group-writable
/// one (a user-private group under umask 002) are accepted.
#[test]
fn a_shared_writable_directory_without_the_sticky_bit_is_refused() {
    use std::os::unix::fs::PermissionsExt as _;
    let directory =
        std::env::temp_dir().join(format!("discover-shared-dir-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&directory);
    std::fs::create_dir_all(&directory).unwrap();
    let name = directory.join("manifest.json");
    for (mode, refused) in [
        (0o777, true),
        (0o773, true),
        (0o1777, false),
        (0o775, false),
    ] {
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(mode)).unwrap();
        let _ = std::fs::remove_file(&name);
        let result = super::write_private_atomically(&name, b"{}");
        assert_eq!(result.is_err(), refused, "mode {mode:o}: {result:?}");
        if refused {
            assert!(
                result.unwrap_err().contains("writable"),
                "mode {mode:o} names the cause"
            );
            assert!(!name.exists(), "mode {mode:o}: nothing published");
        }
    }
    let left: Vec<_> = std::fs::read_dir(&directory)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .filter(|name| name.to_string_lossy().starts_with('.'))
        .collect();
    assert!(left.is_empty(), "{left:?}");
    std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::remove_dir_all(directory).unwrap();
}

/// F-56: a name that turns into a symbolic link while the manifest is
/// written is re-checked before the rename: the link is left as it was,
/// its target untouched, and the temp file is removed.
#[test]
fn a_symlink_planted_after_the_write_is_refused_and_the_temp_removed() {
    let directory =
        std::env::temp_dir().join(format!("discover-publish-race-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&directory);
    std::fs::create_dir_all(&directory).unwrap();
    let name = directory.join("manifest.json");
    let target = directory.join("target");
    let error = write_private_atomically_with(&name, b"{}", || {
        std::os::unix::fs::symlink(&target, &name).unwrap();
    })
    .unwrap_err();
    assert!(error.contains("symbolic link"), "{error}");
    assert!(
        std::fs::symlink_metadata(&name)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert!(!target.exists());
    let mut left: Vec<_> = std::fs::read_dir(&directory)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    left.sort();
    assert_eq!(left, ["manifest.json"], "the temp file was left behind");
    std::fs::remove_dir_all(directory).unwrap();
}

/// A temp name swapped for attacker bytes between the write and the
/// rename must fail closed: nothing attacker-controlled is published.
#[test]
fn a_temp_name_swapped_before_publish_is_refused() {
    let directory =
        std::env::temp_dir().join(format!("discover-publish-swap-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&directory);
    std::fs::create_dir_all(&directory).unwrap();
    let name = directory.join("manifest.json");
    let error = write_private_atomically_with(&name, b"{}", || {
        let temp = std::fs::read_dir(&directory)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .filter(|name| name.to_string_lossy().starts_with(".p11scope-discover."))
            .collect::<Vec<_>>();
        assert_eq!(temp.len(), 1, "one temp file mid-publish: {temp:?}");
        let temp_path = directory.join(&temp[0]);
        std::fs::rename(&temp_path, directory.join("original.tmp")).unwrap();
        std::fs::write(&temp_path, b"{\"attacker\":true}").unwrap();
    })
    .unwrap_err();
    assert!(
        error.contains("replaced") || error.contains("re-check"),
        "names the swapped temp: {error}"
    );
    assert!(!name.exists(), "swapped bytes must never publish");
    std::fs::remove_dir_all(&directory).unwrap();
}

/// Squatting the predictable temp names must not block publishing:
/// allocation retries with fresh randomness instead of failing on
/// someone else's entries.
#[test]
fn squatted_predictable_temp_names_do_not_block_publish() {
    let directory =
        std::env::temp_dir().join(format!("discover-publish-squat-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&directory);
    std::fs::create_dir_all(&directory).unwrap();
    for sequence in 0..128u32 {
        std::fs::write(
            directory.join(format!(
                ".p11scope-discover.{}.{sequence}.tmp",
                std::process::id()
            )),
            b"squat",
        )
        .unwrap();
    }
    let name = directory.join("manifest.json");
    super::write_private_atomically(&name, b"{}").expect("publish beside squatted names");
    assert_eq!(std::fs::read(&name).unwrap(), b"{}");
    std::fs::remove_dir_all(&directory).unwrap();
}

#[test]
fn non_root_effective_root_credentials_are_refused() {
    // A setuid-root helper (or sudo) reaches the root branch with a
    // non-root real uid, where SUDO_UID is attacker-chosen: only a
    // fully-root process may take it.
    for uids in [[1000, 0, 0], [1000, 0, 1000], [0, 0, 1000]] {
        let error =
            super::prepare_drop_with(uids, [1000, 1000, 1000], Some(1001), Some(1001)).unwrap_err();
        assert_eq!(
            error, "refusing discovery with set-id credentials",
            "{uids:?}"
        );
    }
}

#[test]
fn fully_root_credentials_take_the_drop_branch() {
    let target = super::prepare_drop_with([0, 0, 0], [0, 0, 0], Some(1000), Some(1000)).unwrap();
    assert_eq!(target.uid, 1000);
    assert_eq!(target.gid, 1000);
    assert!(target.credential_transition);
    let target = super::prepare_drop_with([0, 0, 0], [0, 0, 0], None, None).unwrap();
    assert_eq!(target.uid, 65_534);
    assert_eq!(target.gid, 65_534);
    assert!(target.credential_transition);
}

#[test]
fn ordinary_credentials_keep_their_identity() {
    let target =
        super::prepare_drop_with([1000, 1000, 1000], [1000, 1000, 1000], None, None).unwrap();
    assert_eq!(target.uid, 1000);
    assert_eq!(target.gid, 1000);
    assert!(!target.credential_transition);
    // The non-root branch keeps refusing set-id credentials and gid 0.
    for (uids, gids) in [
        ([1000, 1000, 0], [1000, 1000, 1000]),
        ([1000, 1000, 1000], [1000, 1000, 0]),
        ([1000, 1000, 1000], [0, 0, 0]),
    ] {
        let error = super::prepare_drop_with(uids, gids, None, None).unwrap_err();
        assert_eq!(
            error, "refusing discovery with set-id credentials",
            "{uids:?}/{gids:?}"
        );
    }
}

use p11scope_discover::manifest::*;

fn invalid_manifest() -> Manifest {
    Manifest {
        schema: "bogus".into(),
        module_path: "/x.so".into(),
        objects: vec![],
        provenance_objects: vec![],
        interface_list: Acquisition::Absent,
        surfaces: vec![],
        vendor_interfaces: vec![],
        alias_groups: vec![],
        selection_evidence: SelectionEvidence::default(),
        getters: vec![],
    }
}

/// The canonical 3.2 interface layout, from the same catalogue the
/// validator checks surfaces against.
fn canonical_32_names() -> Vec<&'static str> {
    use pkcs11_module::{Surface, TableSet, tables_for};
    let version = cryptoki_sys::CK_VERSION { major: 3, minor: 2 };
    let spans = match tables_for(Surface::StandardInterface { version }) {
        TableSet::Walk(spans) | TableSet::WalkKnownPrefix(spans) => spans,
        TableSet::Refuse => panic!("the 3.2 layout must walk"),
    };
    spans
        .iter()
        .flat_map(|span| span.fields().iter().map(|field| field.name))
        .collect()
}

/// One structurally valid surface at every string bound: full
/// canonical functions, each with a 4096-byte reason and an
/// 8192-hex-digit path.
fn maxed_surface(index: usize, names: &[&'static str]) -> SurfaceRecord {
    SurfaceRecord {
        source: SurfaceSource::Interface {
            index,
            raw_name_hex: Some("ab".repeat(256)),
            name_lossy: Some("n".repeat(768)),
            name_error: Some("e".repeat(4096)),
            flags: 0,
            classification: InterfaceClassification::CorroboratedStandardPrefix,
        },
        acquisition: Acquisition::Ok,
        version: Some(Version { major: 3, minor: 2 }),
        walk: WalkOutcome::KnownPrefix,
        functions: names
            .iter()
            .map(|name| FunctionRecord {
                name: name.to_string(),
                resolution: Resolution::UnusableFile {
                    reason: "r".repeat(4096),
                    path_hex: "cd".repeat(4096),
                },
            })
            .collect(),
    }
}

/// A structurally valid manifest with `surface_count` maxed 3.2
/// surfaces plus the required legacy record.
fn sized_manifest(surface_count: usize, names: &[&'static str]) -> Manifest {
    let hex = "11".repeat(32);
    let identity = p11scope_manifest::identity::ObjectIdentity {
        kind: p11scope_manifest::identity::IdentityKind::Sha256,
        value: Some(hex.clone()),
        sha256: Some(hex),
        reusable: true,
        note: None,
    };
    let mut surfaces = vec![SurfaceRecord {
        source: SurfaceSource::LegacyFunctionList,
        acquisition: Acquisition::Absent,
        version: None,
        walk: WalkOutcome::NotWalked,
        functions: vec![],
    }];
    surfaces.extend((0..surface_count).map(|index| maxed_surface(index, names)));
    Manifest {
        schema: p11scope_manifest::manifest::SCHEMA.to_string(),
        module_path: "/obj/mod.so".into(),
        objects: vec![ObjectRecord {
            id: 0,
            path: "/obj/mod.so".into(),
            identity: identity.clone(),
        }],
        provenance_objects: vec![ProvenanceObject {
            path: "/obj/mod.so".into(),
            device_major: 8,
            device_minor: 1,
            inode: 7,
            identity,
        }],
        interface_list: Acquisition::Ok,
        surfaces,
        vendor_interfaces: vec![],
        alias_groups: vec![],
        selection_evidence: SelectionEvidence::default(),
        getters: vec![],
    }
}

#[test]
fn structurally_invalid_helper_manifest_is_refused_before_writing() {
    let error = super::validated_manifest_json(&invalid_manifest()).unwrap_err();
    assert!(error.contains("observer would reject"), "{error}");
}

#[test]
fn oversize_helper_manifest_is_refused_before_writing() {
    let names = canonical_32_names();
    let big = sized_manifest(24, &names);
    assert!(
        p11scope_manifest::validate::validate_structure(&big).is_empty(),
        "the oversize fixture must be structurally valid"
    );
    let json = serde_json::to_string_pretty(&big).unwrap();
    assert!(
        json.len() as u64 > p11scope_manifest::validate::MAX_MANIFEST_BYTES,
        "the fixture must actually breach 16 MiB: {} bytes",
        json.len()
    );
    let error = super::validated_manifest_json(&big).unwrap_err();
    assert!(error.contains("limit"), "{error}");
    // Control: one surface is accepted, so the refusal is the size.
    let small = sized_manifest(1, &names);
    assert!(super::validated_manifest_json(&small).is_ok());
}

fn publish_dir(name: &str) -> std::path::PathBuf {
    let directory =
        std::env::temp_dir().join(format!("discover-publish-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&directory);
    std::fs::create_dir_all(&directory).unwrap();
    directory
}

/// The factored write path refuses an invalid manifest before any
/// temporary file exists: nothing is published and nothing is left
/// behind. A plain-serialize mutant at the validated call publishes
/// the file and fails here.
/// Skeleton for the size-boundary tests: minimal interface
/// surfaces (no name evidence) with canonical functions whose
/// unusable-file reasons carry `reason_lens` bytes in order.
fn boundary_skeleton(
    surface_count: usize,
    names: &[&'static str],
    reason_lens: &[usize],
) -> Manifest {
    let hex = "11".repeat(32);
    let identity = p11scope_manifest::identity::ObjectIdentity {
        kind: p11scope_manifest::identity::IdentityKind::Sha256,
        value: Some(hex.clone()),
        sha256: Some(hex),
        reusable: true,
        note: None,
    };
    let mut surfaces = vec![SurfaceRecord {
        source: SurfaceSource::LegacyFunctionList,
        acquisition: Acquisition::Absent,
        version: None,
        walk: WalkOutcome::NotWalked,
        functions: vec![],
    }];
    let mut lens = reason_lens.iter();
    for index in 0..surface_count {
        surfaces.push(SurfaceRecord {
            source: SurfaceSource::Interface {
                index,
                raw_name_hex: None,
                name_lossy: None,
                name_error: None,
                flags: 0,
                classification: InterfaceClassification::CorroboratedStandardPrefix,
            },
            acquisition: Acquisition::Ok,
            version: Some(Version { major: 3, minor: 2 }),
            walk: WalkOutcome::KnownPrefix,
            functions: names
                .iter()
                .map(|name| FunctionRecord {
                    name: name.to_string(),
                    resolution: Resolution::UnusableFile {
                        reason: "r".repeat(*lens.next().unwrap()),
                        path_hex: String::new(),
                    },
                })
                .collect(),
        });
    }
    Manifest {
        schema: p11scope_manifest::manifest::SCHEMA.to_string(),
        module_path: "/obj/mod.so".into(),
        objects: vec![ObjectRecord {
            id: 0,
            path: "/obj/mod.so".into(),
            identity: identity.clone(),
        }],
        provenance_objects: vec![ProvenanceObject {
            path: "/obj/mod.so".into(),
            device_major: 8,
            device_minor: 1,
            inode: 7,
            identity,
        }],
        interface_list: Acquisition::Ok,
        surfaces,
        vendor_interfaces: vec![],
        alias_groups: vec![],
        selection_evidence: SelectionEvidence::default(),
        getters: vec![],
    }
}

/// A structurally valid manifest whose pretty JSON is exactly
/// `target_total` bytes: the fixed skeleton is measured once, then
/// per-function reasons (4096 bytes each at most) fill the exact
/// remainder. Panics unless the total lands exactly on target, so a
/// boundary test built on it cannot drift off the boundary.
fn exact_size_manifest(target_total: u64) -> Manifest {
    let names = canonical_32_names();
    const SURFACES: usize = 64;
    let slots = SURFACES * names.len();
    let base = serde_json::to_string_pretty(&boundary_skeleton(SURFACES, &names, &vec![0; slots]))
        .unwrap()
        .len() as u64;
    let fill = target_total
        .checked_sub(base)
        .expect("target above skeleton size") as usize;
    assert!(
        fill <= slots * 4096,
        "target within reason capacity: {fill} > {}",
        slots * 4096
    );
    let mut remaining = fill;
    let mut lens = Vec::with_capacity(slots);
    for _ in 0..slots {
        let take = remaining.min(4096);
        lens.push(take);
        remaining -= take;
    }
    assert_eq!(remaining, 0);
    let manifest = boundary_skeleton(SURFACES, &names, &lens);
    let total = serde_json::to_string_pretty(&manifest).unwrap().len() as u64;
    assert_eq!(
        total, target_total,
        "fixture must sit exactly on the boundary"
    );
    assert!(
        p11scope_manifest::validate::validate_structure(&manifest).is_empty(),
        "the boundary fixture must be structurally valid"
    );
    manifest
}

/// The stdout path appends one trailing newline the byte count must
/// leave room for: JSON of exactly MAX bytes is refused, MAX - 1 is
/// accepted.
#[test]
fn manifest_size_boundary_leaves_room_for_the_stdout_newline() {
    let limit = p11scope_manifest::validate::MAX_MANIFEST_BYTES;
    let under = exact_size_manifest(limit - 1);
    assert!(super::validated_manifest_json(&under).is_ok());
    let at = exact_size_manifest(limit);
    let error = super::validated_manifest_json(&at).unwrap_err();
    assert!(error.contains("limit"), "{error}");
}

#[test]
fn publish_refuses_invalid_manifest_without_writing() {
    let directory = publish_dir("invalid");
    let target = directory.join("manifest.json");
    let error = super::publish_manifest(&invalid_manifest(), Some(&target)).unwrap_err();
    assert!(error.contains("observer would reject"), "{error}");
    assert!(!target.exists(), "nothing published on refusal");
    let left: Vec<_> = std::fs::read_dir(&directory)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    assert!(left.is_empty(), "no temp files on refusal: {left:?}");
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn publish_refuses_oversize_manifest_without_writing() {
    let directory = publish_dir("oversize");
    let target = directory.join("manifest.json");
    let names = canonical_32_names();
    let big = sized_manifest(24, &names);
    let error = super::publish_manifest(&big, Some(&target)).unwrap_err();
    assert!(error.contains("limit"), "{error}");
    assert!(!target.exists(), "nothing published on refusal");
    let left: Vec<_> = std::fs::read_dir(&directory)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    assert!(left.is_empty(), "no temp files on refusal: {left:?}");
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn publish_writes_valid_manifest_bytes_to_file() {
    let directory = publish_dir("valid");
    let target = directory.join("manifest.json");
    let names = canonical_32_names();
    let small = sized_manifest(1, &names);
    let published = super::publish_manifest(&small, Some(&target)).unwrap();
    assert_eq!(std::fs::read(&target).unwrap(), published);
    let back: p11scope_discover::manifest::Manifest = serde_json::from_slice(&published).unwrap();
    assert_eq!(back, small);
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn overflowing_fd_name_fails_snapshot() {
    let directory =
        std::env::temp_dir().join(format!("fd-snapshot-overflow-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let overflow = directory.join("999999999999999999999999999999999999");
    std::fs::write(&overflow, b"not an fd").unwrap();
    let error = collect_proc_fd_snapshot(&directory).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidData);
    let leaked = std::fs::read_dir("/proc/self/fd")
        .unwrap()
        .filter_map(Result::ok)
        .filter_map(|entry| std::fs::read_link(entry.path()).ok())
        .any(|target| target == directory);
    assert!(!leaked, "snapshot directory descriptor leaked");
    std::fs::remove_dir_all(directory).unwrap();
}

fn fd_identity(fd: RawFd) -> Option<(libc::dev_t, libc::ino_t)> {
    let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
    if unsafe { libc::fstat(fd, stat.as_mut_ptr()) } == 0 {
        let stat = unsafe { stat.assume_init() };
        Some((stat.st_dev, stat.st_ino))
    } else {
        assert_eq!(Error::last_os_error().raw_os_error(), Some(libc::EBADF));
        None
    }
}

struct PlantedPipeGuard {
    planted: RawFd,
    identity: (libc::dev_t, libc::ino_t),
    _anchor: std::io::PipeReader,
    _peer: std::io::PipeWriter,
}

impl Drop for PlantedPipeGuard {
    fn drop(&mut self) {
        if fd_identity(self.planted) == Some(self.identity) {
            let _ = unsafe { libc::close(self.planted) };
        }
    }
}

#[test]
fn close_range_failure_uses_verified_proc_fallback() {
    let (anchor, peer) = std::io::pipe().unwrap();
    let identity = fd_identity(anchor.as_raw_fd()).expect("pipe anchor fstat");
    let planted = anchor.try_clone().unwrap().into_raw_fd();
    let guard = PlantedPipeGuard {
        planted,
        identity,
        _anchor: anchor,
        _peer: peer,
    };
    assert_eq!(fd_identity(planted), Some(guard.identity));

    let closed = std::cell::RefCell::new(Vec::new());
    let enumeration_fd = 1_000_000;
    let result = close_inherited_descriptors_with(
        || Err(Error::from_raw_os_error(libc::EPERM)),
        || Ok((enumeration_fd, vec![planted, enumeration_fd])),
        |fd| {
            if fd == enumeration_fd {
                return Err(Error::from_raw_os_error(libc::EBADF));
            }
            if unsafe { libc::close(fd) } == 0 {
                closed.borrow_mut().push(fd);
                Ok(())
            } else {
                Err(Error::last_os_error())
            }
        },
    );
    assert!(result.is_ok(), "verified fallback failed: {result:?}");
    assert_eq!(closed.borrow().as_slice(), &[planted]);
    assert_ne!(
        fd_identity(planted),
        Some(guard.identity),
        "planted descriptor {planted} still refers to the original pipe"
    );
}

#[test]
fn unreadable_proc_fallback_fails_closed_without_closing_any_fd() {
    let close_calls = std::cell::Cell::new(0);
    let result = close_inherited_descriptors_with(
        || Err(Error::from_raw_os_error(libc::EPERM)),
        || {
            Err(Error::new(
                ErrorKind::PermissionDenied,
                "injected /proc denial",
            ))
        },
        |_| {
            close_calls.set(close_calls.get() + 1);
            Ok(())
        },
    );
    assert_eq!(result.unwrap_err().kind(), ErrorKind::PermissionDenied);
    assert_eq!(close_calls.get(), 0);
}

#[test]
fn non_enumeration_ebadf_fails_closed() {
    let data_fd = 1_000_000;
    let enumeration_fd = 2_000_000;
    let result = close_inherited_descriptors_with(
        || Err(Error::from_raw_os_error(libc::EPERM)),
        || Ok((enumeration_fd, vec![data_fd, enumeration_fd])),
        |fd| {
            if fd == data_fd {
                Err(Error::from_raw_os_error(libc::EBADF))
            } else {
                Ok(())
            }
        },
    );
    assert_eq!(result.unwrap_err().raw_os_error(), Some(libc::EBADF));
}

/// The manifest's name survives a power loss only once its directory is
/// synced.
#[test]
fn a_published_manifest_has_its_directory_synced() {
    let directory = std::env::temp_dir().join(format!("discover-dir-sync-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let name = directory.join("manifest.json");
    let published = write_private_atomically_with(&name, b"{}", || {}).unwrap();
    assert!(published.directory_synced);
    assert_eq!(std::fs::read(&name).unwrap(), b"{}");
    std::fs::remove_file(&name).unwrap();
    std::fs::remove_dir(&directory).unwrap();
}
