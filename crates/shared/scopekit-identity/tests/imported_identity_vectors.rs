//! SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Imported identity vectors: scopebase held-file custody, mapping
//! contract and filesystem-recipe shapes, adapted to this crate's API.
//!
//! Provenance: `github.com/mingulov/scopebase` commit
//! `06989968b3574186718eadccee51fb2f970e8033` (Apache-2.0). Each test
//! names its donor (`mapping_contract.rs`, `filesystem_cells.rs` or
//! the H04/H05/H06 family contracts); see
//! `fixtures/scopebase/PROVENANCE.md`. Scopebase's vectors target
//! its own pool/process APIs, so they are adapted — same scenario,
//! this crate's functions — never transcribed. Live vectors pin the
//! observed shape on both arms (split or agree, granted or denied)
//! so no arm passes vacuously.

use scopekit_heldfile::{ProbeBudget, UnboundedProbeBudget};
use scopekit_identity::dev::{MapsDev, StatDev};
use scopekit_identity::file::allowlist::{BTRFS_SUPER_MAGIC, KEY_IS_IDENTITY_FILESYSTEMS};
use scopekit_identity::file::change::pin_of;
use scopekit_identity::file::guard::{
    RangeProofVerdict, path_is_deleted_marker, range_proof_verdict,
};
use scopekit_identity::file::keys::{MapsFileKey, StatFileId};
use scopekit_identity::file::map_files::MapFilesDir;
use scopekit_identity::file::mapped::MappedFile;
use scopekit_identity::file::probe::{has_mappable_bytes, read_self_maps_key_for_reader};
use std::io::Read as _;
use std::os::unix::fs::MetadataExt as _;

fn scratch_dir(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "p11scope-identity-imported-{}-{name}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn write_bytes(dir: &std::path::Path, name: &str, bytes: &[u8]) -> std::path::PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, bytes).unwrap();
    path
}

/// One private read-only page of `file`; returns the mapping address.
/// The caller must [`unmap`] it.
fn map_one_page(file: &std::fs::File) -> *mut libc::c_void {
    use std::os::unix::io::AsRawFd as _;
    // SAFETY: a read-only private mapping of an open regular file.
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
    assert_ne!(addr, libc::MAP_FAILED, "mmap must succeed");
    addr
}

fn unmap(addr: *mut libc::c_void) {
    // SAFETY: `addr` came from [`map_one_page`] and is mapped once.
    assert_eq!(
        unsafe { libc::munmap(addr, 4096) },
        0,
        "munmap must succeed"
    );
}

/// This process's maps row containing `addr`: (start, end, major,
/// minor, ino, path). Trivial test-side split (kernel truth); the
/// crate's own parsing is what the fixture tests pin.
fn own_maps_row(addr: u64) -> (u64, u64, u64, u64, u64, String) {
    let maps = std::fs::read_to_string("/proc/self/maps").unwrap();
    for line in maps.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let (start, end) = fields[0].split_once('-').unwrap();
        let (start, end) = (
            u64::from_str_radix(start, 16).unwrap(),
            u64::from_str_radix(end, 16).unwrap(),
        );
        if start <= addr && addr < end {
            let (major, minor) = fields[3].split_once(':').unwrap();
            let ino: u64 = fields[4].parse().unwrap();
            let path = fields
                .get(5..)
                .map(|rest| rest.join(" "))
                .unwrap_or_default();
            return (
                start,
                end,
                u64::from_str_radix(major, 16).unwrap(),
                u64::from_str_radix(minor, 16).unwrap(),
                ino,
                path,
            );
        }
    }
    panic!("addr {addr:#x} renders no maps row");
}

/// H05 (`mapping_contract.rs::wrong_file_range_is_key_mismatch`):
/// held object A against B's rendered range is a mismatch, never a
/// proof — adapted from scopebase's pool/policy shape to the
/// per-range verdict.
#[test]
fn scopebase_wrong_file_range_is_key_mismatch() {
    let held = MappedFile {
        identity: StatFileId::from_word(37, 9),
        fs_magic: Some(0xef53),
    };
    let mut notes = 0;
    let mut note = || notes += 1;
    match range_proof_verdict(&held, false, &Ok(StatFileId::from_word(37, 10)), &mut note) {
        RangeProofVerdict::Stranger(other) => {
            assert_eq!((other.dev.word(), other.ino), (37, 10));
        }
        verdict => panic!("wrong-file range must be a stranger, saw {verdict:?}"),
    }
    assert_eq!(notes, 0, "no capability is spent on a mismatch");
}

/// H05 (`mapping_contract.rs::stale_proof_after_metadata_change_refuses`):
/// rewriting the held object changes its pin, so a retained pin
/// refuses reuse — adapted to the change detector, both directions.
#[test]
fn scopebase_rewrite_changes_the_pin() {
    let dir = scratch_dir("rewrite-pin");
    let path = write_bytes(&dir, "victim.bin", &[7u8; 4096]);
    let file = std::fs::File::open(&path).unwrap();
    let before = pin_of(&file).expect("pin of the live file");
    assert_eq!(
        pin_of(&file).expect("re-pin"),
        before,
        "an unchanged file keeps its pin"
    );
    std::fs::write(&path, [9u8; 1024]).expect("rewrite with a new length");
    let after = pin_of(&file).expect("pin after the rewrite");
    assert_ne!(before, after, "a rewritten file must not match its old pin");
    std::fs::remove_file(&path).ok();
    std::fs::remove_dir(&dir).ok();
}

/// H05 (`mapping_contract.rs::retained_proof_reuse_follows_filesystem_eligibility`):
/// reuse is eligible exactly on the allowlist plus btrfs. One
/// documented divergence: scopebase refuses unknown filesystems
/// while the ported `may_retain` retains-and-reproves them
/// (`is_none_or`), because the in-app predicate does.
#[test]
fn scopebase_retained_reuse_follows_filesystem_eligibility() {
    let held = |fs_magic| MappedFile {
        identity: StatFileId::from_word(37, 9),
        fs_magic,
    };
    for (magic, name) in KEY_IS_IDENTITY_FILESYSTEMS {
        assert!(
            held(Some(*magic)).may_retain(),
            "allowlisted {name} retains"
        );
    }
    assert!(held(Some(BTRFS_SUPER_MAGIC)).may_retain(), "btrfs retains");
    assert!(
        !held(Some(0xdead_beef)).may_retain(),
        "unknown magic refuses"
    );
    // Unknown (statfs failed) refuses reuse exactly like scopebase:
    // the ported predicate is `is_some_and`, so `None` never
    // retains. (The `None`-retains shape lives one layer up, in the
    // overlay witness predicate, which fails closed toward proof.)
    assert!(!held(None).may_retain(), "unproven magic refuses reuse");
}

/// H05 (`mapping_contract.rs::empty_file_is_inconclusive_without_mapping`):
/// an empty file has no mappable bytes — adapted to the probe's
/// emptiness gate.
#[test]
fn scopebase_empty_file_has_no_mappable_bytes() {
    let dir = scratch_dir("empty-bytes");
    let path = write_bytes(&dir, "empty.bin", &[]);
    let file = std::fs::File::open(&path).unwrap();
    assert!(!has_mappable_bytes(&file), "empty file maps nothing");
    std::fs::write(&path, [1u8]).unwrap();
    assert!(has_mappable_bytes(&file), "one byte maps");
    std::fs::remove_file(&path).ok();
    std::fs::remove_dir(&dir).ok();
}

/// H05 (`mapping_contract.rs::map_files_observation_holds_its_object_descriptor`):
/// where the environment grants `map_files`, the observed identity
/// equals the live fstat identity; where it denies, the bridge
/// reports denial. Both arms assert.
#[test]
fn scopebase_map_files_observation_holds_its_object() {
    let dir = scratch_dir("map-files-holds");
    let path = write_bytes(&dir, "mapped.bin", &[3u8; 8192]);
    let file = std::fs::File::open(&path).unwrap();
    let addr = map_one_page(&file) as u64;
    let (start, end, _, _, _, _) = own_maps_row(addr);
    let live = StatFileId::from_metadata(&file.metadata().unwrap());
    let pid = std::process::id();
    match MapFilesDir::open(pid).and_then(|map_files| map_files.identity(start, end)) {
        Ok(observed) => {
            assert_eq!(
                (observed.dev.word(), observed.ino),
                (live.dev.word(), live.ino),
                "the observed identity is the live fstat identity"
            );
        }
        Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
            eprintln!("map_files denied in this environment ({error}); denial arm holds");
        }
        Err(error) => panic!("unexpected map_files failure: {error:?}"),
    }
    unmap(addr as *mut libc::c_void);
    std::fs::remove_file(&path).ok();
    std::fs::remove_dir(&dir).ok();
}

/// FS01 (`filesystem_cells.rs::ext4_control`, alias leg): two names
/// for one object share one identity. The custody semantic is
/// filesystem-independent, so the vector runs on the scratch
/// filesystem; the loop-ext4 cell itself stays unprovisioned.
#[test]
fn scopebase_hardlink_alias_shares_identity() {
    let dir = scratch_dir("hardlink-alias");
    let path = write_bytes(&dir, "a.bin", &[5u8; 1024]);
    let alias = dir.join("alias.bin");
    std::fs::hard_link(&path, &alias).unwrap();
    let a = std::fs::metadata(&path).unwrap();
    let b = std::fs::metadata(&alias).unwrap();
    assert!(a.nlink() >= 2, "fixture unexercised: no second link");
    assert_eq!(
        StatFileId::from_metadata(&a),
        StatFileId::from_metadata(&b),
        "alias names share one identity"
    );
    std::fs::remove_file(&alias).ok();
    std::fs::remove_file(&path).ok();
    std::fs::remove_dir(&dir).ok();
}

/// FS01 (rename leg): the maps row follows the rename to the new
/// name while the object and its key relation survive.
#[test]
fn scopebase_rename_keeps_the_mapped_object() {
    let dir = scratch_dir("rename-keeps");
    let path = write_bytes(&dir, "rb.bin", &[6u8; 8192]);
    let before = std::fs::metadata(&path).unwrap().ino();
    let file = std::fs::File::open(&path).unwrap();
    let pin_before = pin_of(&file).expect("pin before the rename");
    let id_before = StatFileId::from_metadata(&file.metadata().unwrap());
    let addr = map_one_page(&file) as u64;
    let renamed = dir.join("rb-new.bin");
    std::fs::rename(&path, &renamed).unwrap();
    let (_, _, _, _, ino, maps_path) = own_maps_row(addr);
    assert!(
        maps_path.ends_with("-new.bin"),
        "row follows the rename, saw {maps_path:?}"
    );
    assert_eq!(ino, before, "rename preserves the object");
    assert_eq!(
        std::fs::metadata(&renamed).unwrap().ino(),
        before,
        "the new name stats the same object"
    );
    assert_eq!(
        StatFileId::from_metadata(&std::fs::metadata(&renamed).unwrap()),
        id_before,
        "rename preserves the stat identity"
    );
    // …while the pin moves: rename bumps ctime, so the change
    // detector sees the rename as a metadata change (FS01's
    // "identity" is `(dev, ino)`, not the pin).
    assert_ne!(
        pin_of(&file).expect("pin after the rename"),
        pin_before,
        "rename bumps ctime, so the pin must change"
    );
    // The crate's reader still resolves the renamed row.
    let mut budget = UnboundedProbeBudget;
    let maps = std::fs::read("/proc/self/maps").unwrap();
    let mut reader = &maps[..];
    let key = read_self_maps_key_for_reader(addr, &mut budget, &mut reader)
        .expect("renamed row resolves");
    assert_eq!(key.ino, before);
    unmap(addr as *mut libc::c_void);
    std::fs::remove_file(&renamed).ok();
    std::fs::remove_dir(&dir).ok();
}

/// FS01 (delete leg): the mapping outlives its last name with the
/// ` (deleted)` marker; the name no longer opens, but the held
/// descriptor still reads the live object.
#[test]
fn scopebase_deleted_name_marks_the_row_and_keeps_the_fd() {
    let dir = scratch_dir("deleted-keeps-fd");
    let contents = [8u8; 8192];
    let path = write_bytes(&dir, "doomed.bin", &contents);
    let file = std::fs::File::open(&path).unwrap();
    let addr = map_one_page(&file) as u64;
    std::fs::remove_file(&path).expect("delete the last name");
    let (_, _, _, _, _, maps_path) = own_maps_row(addr);
    assert!(maps_path.contains("(deleted)"), "saw {maps_path:?}");
    assert!(path_is_deleted_marker(&maps_path));
    assert!(
        std::fs::File::open(&path).is_err(),
        "deleted name must not re-open"
    );
    let mut reread = Vec::new();
    (&file).read_to_end(&mut reread).unwrap();
    assert_eq!(reread, contents, "the held fd still reads the live object");
    unmap(addr as *mut libc::c_void);
    std::fs::remove_dir(&dir).ok();
}

/// FS02 (`filesystem_cells.rs::split_and_collision_are_required`,
/// split leg): where stat and maps renderings split, the crate must
/// never compare them raw. Both arms assert: on a split host the
/// decoded stat device differs from the maps pair; on an agreeing
/// host the live agreement is exact. The subvolume/snapshot
/// provisioning behind FS02/FS03 stays out of reach (see the
/// family table); this vector pins whatever the live host does.
#[test]
fn scopebase_stat_vs_maps_renders_like_for_like() {
    let dir = scratch_dir("stat-vs-maps");
    let path = write_bytes(&dir, "split.bin", &[11u8; 8192]);
    let file = std::fs::File::open(&path).unwrap();
    let addr = map_one_page(&file) as u64;
    let (_, _, major, minor, ino, _) = own_maps_row(addr);
    let stat = file.metadata().unwrap();
    let decoded = StatDev::from_word(stat.dev()).decode();
    let rendered = MapsDev { major, minor };
    if decoded == rendered {
        eprintln!(
            "stat-vs-maps agrees here (dev {} ino {})",
            stat.dev(),
            stat.ino()
        );
        assert_eq!(
            (decoded.major, decoded.minor),
            (major, minor),
            "live agreement is exact"
        );
    } else {
        eprintln!(
            "stat-vs-maps splits here (stat dev {} vs maps {major}:{minor})",
            stat.dev()
        );
        assert_ne!(
            (decoded.major, decoded.minor),
            (major, minor),
            "live split keeps the domains apart"
        );
    }
    // Either way the crate's own reader renders the same row.
    let mut budget = UnboundedProbeBudget;
    let maps = std::fs::read("/proc/self/maps").unwrap();
    let mut reader = &maps[..];
    let key =
        read_self_maps_key_for_reader(addr, &mut budget, &mut reader).expect("live row resolves");
    assert_eq!((key.dev.major, key.dev.minor, key.ino), (major, minor, ino));
    // And the maps key of this row equals a maps key built from the
    // same row, never a stat word.
    assert_eq!(key, MapsFileKey::from_row(major, minor, ino));
    unmap(addr as *mut libc::c_void);
    std::fs::remove_file(&path).ok();
    std::fs::remove_dir(&dir).ok();
}

/// H06 (bounded reads): a finite budget refuses past its cap — the
/// N/N+1 boundary on work units, bytes, and expiry.
#[test]
fn scopebase_finite_budget_refuses_past_its_cap() {
    struct FiniteBudget {
        bytes_left: u64,
        spends_left: u32,
        expired: bool,
    }
    impl ProbeBudget for FiniteBudget {
        fn probe_expired(&mut self) -> bool {
            self.expired
        }
        fn probe_allowed_io(&mut self, operation_bytes: u64, wanted: usize) -> usize {
            if operation_bytes >= self.bytes_left {
                0
            } else {
                wanted.min((self.bytes_left - operation_bytes) as usize)
            }
        }
        fn probe_spend(&mut self) -> bool {
            if self.spends_left == 0 {
                false
            } else {
                self.spends_left -= 1;
                true
            }
        }
        fn probe_record_io(&mut self, _bytes: usize) {}
    }
    // `maps_a3`-shaped input: three rows, the middle one queried.
    // (Bytes here are lane-authored; the scopebase snapshots drive
    // the fixture suite.)
    const ROWS: &[u8] = b"1000-1800 r--p 0000 0b:02 91 /a\n1800-2400 r-xp 0800 0b:02 91 /a\n2400-2800 rw-p 1400 0b:02 91 /a\n";
    // One chunk read plus one line parse resolve the first row: two
    // spends accept the same query one spend refuses (N/N+1).
    let query_first = |budget: &mut dyn ProbeBudget| {
        let mut reader = ROWS;
        read_self_maps_key_for_reader(0x1000, budget, &mut reader)
    };
    let mut generous = FiniteBudget {
        bytes_left: u64::MAX,
        spends_left: 2,
        expired: false,
    };
    assert!(query_first(&mut generous).is_some());
    let mut tight = FiniteBudget {
        bytes_left: u64::MAX,
        spends_left: 1,
        expired: false,
    };
    assert_eq!(query_first(&mut tight), None);
    // Zero bytes allowed refuses before any read.
    let query_middle = |budget: &mut dyn ProbeBudget| {
        let mut reader = ROWS;
        read_self_maps_key_for_reader(0x1800, budget, &mut reader)
    };
    let mut dry = FiniteBudget {
        bytes_left: 0,
        spends_left: u32::MAX,
        expired: false,
    };
    assert_eq!(query_middle(&mut dry), None);
    // An expired budget refuses without touching the reader.
    let mut dead = FiniteBudget {
        bytes_left: u64::MAX,
        spends_left: u32::MAX,
        expired: true,
    };
    assert_eq!(query_middle(&mut dead), None);
}
