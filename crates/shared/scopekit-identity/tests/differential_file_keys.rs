//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//!
//! Differential tests: `scopekit_identity::file::{keys, change}` against
//! the in-tree logic on the same inputs. Three oracles agree on every
//! input:
//!
//! - the frozen copies in `mod oracle` below (verbatim copies of the
//!   in-tree items at v0.8.1 (`dev/v0.8.2` base `aa0b9aaf8`), pinned by
//!   `MIRRORS.toml`: any later fix to the old item turns the mirror check
//!   red until the copy and the crate follow);
//! - the live in-tree functions where reachable (`p11scope_manifest`
//!   for the maps-key shape, `libc` directly for the exact operations
//!   the constructors perform);
//! - recorded corpora (`corpus/file_keys.txt`, `corpus/file_change.txt`)
//!   reproducing live btrfs/tmpfs captures and the in-tree tests'
//!   pinned shapes (the `(0,37)` anon device, the `(0,35)` maps device,
//!   the overlay `(0,41)`/`(0,21)` split, the `(8,1)` ext4 key).
//!
//! The three `FileIdentity` copies disagree on shape (field names, and
//! `run/launch_exec.rs` fusing the change stamp); the tests pin each
//! copy's fields separately, and the crate's split (`StatFileId` + `Pin`)
//! against all three at once.

use scopekit_identity::dev::{MapsDev, StatDev};
use scopekit_identity::file::change;
use scopekit_identity::file::change::{pin_from_metadata, pin_from_stat, pin_of, pin_of_fd};
use scopekit_identity::file::keys::{KernelFileId, MapsFileKey, StatFileId};
use std::os::unix::fs::MetadataExt as _;

/// Frozen copies of the ported in-tree items (see `MIRRORS.toml`).
/// Verbatim: token-identical to the old items ignoring visibility,
/// comments and whitespace. Do not "improve" these; a red mirror check
/// refreshes them from the old file, which then reds the tests below
/// until the crate follows.
mod oracle {
    use std::os::unix::fs::MetadataExt as _;

    /// Test-observer stub: the old `pin_of`/`pin_of_fd` bodies call
    /// `provider_metadata_read_test::metadata_read()` under
    /// `#[cfg(test)]`. Integration tests compile with `cfg(test)`, so
    /// the copied lines need this name to exist; it records nothing.
    /// Not compared (only the `fn` bodies below are mirror-checked).
    mod provider_metadata_read_test {
        pub fn metadata_read() {}
    }

    /// Copy of `FileIdentity` (`src/discovery/identity/file_proofs_keys.rs:54`): the
    /// shape the frozen constructor below builds. Not itself a mirror
    /// row (the crate's `StatFileId` is the new shape, not a port).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    pub struct IdentityFile {
        pub dev: u64,
        pub ino: u64,
    }

    impl IdentityFile {
        /// Copy of `FileIdentity::of` (`src/discovery/identity/file_proofs_keys.rs:60`).
        pub fn of(metadata: &std::fs::Metadata) -> Self {
            Self {
                dev: metadata.dev(),
                ino: metadata.ino(),
            }
        }
    }

    /// Copy of `FileIdentity` (`src/discovery/identity/file_proofs_keys.rs:54`).
    #[derive(Clone, Copy, PartialEq, Eq)]
    pub struct OutputFile {
        pub device: u64,
        pub inode: u64,
    }

    impl OutputFile {
        /// Copy of `FileIdentity::from_metadata` (`src/output.rs:32`).
        pub fn from_metadata(metadata: &std::fs::Metadata) -> Self {
            Self {
                device: metadata.dev(),
                inode: metadata.ino(),
            }
        }
    }

    /// Copy of `FileIdentity` (`src/discovery/identity/file_proofs_keys.rs:54`): the fused shape
    /// (identity plus change stamp).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct RunFile {
        pub device: u64,
        pub inode: u64,
        pub size: u64,
        pub ctime: i64,
        pub ctime_ns: i64,
    }

    impl RunFile {
        /// Copy of `FileIdentity::of` (`src/discovery/identity/file_proofs_keys.rs:60`).
        pub fn of(metadata: &std::fs::Metadata) -> Self {
            Self {
                device: metadata.dev(),
                inode: metadata.ino(),
                size: metadata.len(),
                ctime: metadata.ctime(),
                ctime_ns: metadata.ctime_nsec(),
            }
        }
    }

    /// Copy of `Pin` (`src/discovery/identity/pins_table.rs:8`).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    pub struct Pin {
        pub ino: u64,
        pub size: u64,
        pub ctime: (i64, i64),
    }

    /// Copy of `pin_of` (`src/discovery/identity/pins_table.rs:14`).
    pub fn pin_of(file: &std::fs::File) -> Result<Pin, String> {
        #[cfg(test)]
        provider_metadata_read_test::metadata_read();
        let md = file
            .metadata()
            .map_err(|error| format!("fstat failed: {error}"))?;
        Ok(pin_from_metadata(&md))
    }

    /// Copy of `pin_of_fd` (`src/discovery/identity/pins_table.rs:26`).
    pub fn pin_of_fd(fd: std::os::fd::BorrowedFd<'_>) -> Result<Pin, String> {
        #[cfg(test)]
        provider_metadata_read_test::metadata_read();
        use std::os::unix::io::AsRawFd as _;
        let mut stat: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: fstat only reads; `fd` is borrowed, hence open.
        if unsafe { libc::fstat(fd.as_raw_fd(), &mut stat) } != 0 {
            return Err(format!("fstat failed: {}", std::io::Error::last_os_error()));
        }
        Ok(Pin {
            ino: stat.st_ino,
            size: stat.st_size as u64,
            ctime: (stat.st_ctime, stat.st_ctime_nsec),
        })
    }

    /// Copy of `pin_from_stat` (`src/discovery/identity/pins_table.rs:44`).
    pub fn pin_from_stat(stat: &libc::stat) -> Pin {
        Pin {
            ino: stat.st_ino,
            size: stat.st_size as u64,
            ctime: (stat.st_ctime, stat.st_ctime_nsec),
        }
    }

    /// Copy of `pin_from_metadata` (`src/discovery/identity/pins_table.rs:52`).
    pub fn pin_from_metadata(md: &std::fs::Metadata) -> Pin {
        Pin {
            ino: md.ino(),
            size: md.len(),
            ctime: (md.ctime(), md.ctime_nsec()),
        }
    }
}

/// A real file for constructor fixtures. Uses the process temp dir so
/// the `TMPDIR` lane override applies (same pattern as the manifest
/// probe fixtures). Returns the path and the opened file; the caller
/// removes the path.
fn key_tempfile(name: &str) -> (std::path::PathBuf, std::fs::File) {
    let dir = std::env::temp_dir().join(format!(
        "p11scope-identity-keys-{}-{name}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("keyed.so");
    std::fs::write(&path, "p11scope-file-keys:page-one").unwrap();
    let file = std::fs::File::open(&path).unwrap();
    (path, file)
}

/// The `st_dev` word, inode number and `(size, ctime)` of one live
/// file, read once through `std` for the differential comparisons.
fn live_parts(file: &std::fs::File) -> (u64, u64, u64, (i64, i64)) {
    let md = file.metadata().unwrap();
    (md.dev(), md.ino(), md.len(), (md.ctime(), md.ctime_nsec()))
}

#[test]
fn stat_from_metadata_matches_all_three_copies() {
    let (path, file) = key_tempfile("stat-three");
    let md = file.metadata().unwrap();
    let key = StatFileId::from_metadata(&md);
    let identity = oracle::IdentityFile::of(&md);
    let output = oracle::OutputFile::from_metadata(&md);
    let run = oracle::RunFile::of(&md);
    // All three copies read the same (st_dev, st_ino); only the field
    // names differ (dev/ino vs device/inode).
    assert_eq!((key.dev.word(), key.ino), (identity.dev, identity.ino));
    assert_eq!((key.dev.word(), key.ino), (output.device, output.inode));
    assert_eq!((key.dev.word(), key.ino), (run.device, run.inode));
    let (dev, ino, _, _) = live_parts(&file);
    assert_eq!((key.dev.word(), key.ino), (dev, ino));
    std::fs::remove_file(&path).ok();
}

#[test]
fn stat_from_stat_matches_the_metadata_shape() {
    let (path, file) = key_tempfile("stat-stat");
    use std::os::fd::AsRawFd as _;
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    assert_eq!(unsafe { libc::fstat(file.as_raw_fd(), &mut stat) }, 0);
    let from_stat = StatFileId::from_stat(&stat);
    let from_metadata = StatFileId::from_metadata(&file.metadata().unwrap());
    // The `MapFilesDir::identity` construction reads the same two
    // fields as the metadata constructor.
    assert_eq!(from_stat, from_metadata);
    assert_eq!(from_stat.dev.word(), stat.st_dev);
    assert_eq!(from_stat.ino, stat.st_ino);
    std::fs::remove_file(&path).ok();
}

#[test]
fn run_copy_size_ctime_is_the_pin() {
    // `run.rs` fuses the change stamp into its `FileIdentity`; the
    // crate splits it into `StatFileId` + `Pin`. Both halves agree
    // with the fused copy field by field.
    let (path, file) = key_tempfile("run-split");
    let md = file.metadata().unwrap();
    let run = oracle::RunFile::of(&md);
    let key = StatFileId::from_metadata(&md);
    let pin = pin_from_metadata(&md);
    assert_eq!((key.dev.word(), key.ino), (run.device, run.inode));
    assert_eq!(pin.parts().1, run.size);
    assert_eq!(pin.parts().2, (run.ctime, run.ctime_ns));
    // And the pin half is the oracle pin (same metadata, same fields).
    let oracle_pin = oracle::pin_from_metadata(&md);
    assert_eq!(
        pin.parts(),
        (oracle_pin.ino, oracle_pin.size, oracle_pin.ctime)
    );
    std::fs::remove_file(&path).ok();
}

#[test]
fn pin_matches_oracle_on_live_files() {
    let (path, file) = key_tempfile("pin-live");
    use std::os::fd::AsFd as _;
    let md = file.metadata().unwrap();
    let live = live_parts(&file);
    for (name, got, want) in [
        (
            "pin_of",
            pin_of(&file).unwrap().parts(),
            oracle::pin_of(&file).unwrap(),
        ),
        (
            "pin_of_fd",
            pin_of_fd(file.as_fd()).unwrap().parts(),
            oracle::pin_of_fd(file.as_fd()).unwrap(),
        ),
        (
            "pin_from_metadata",
            pin_from_metadata(&md).parts(),
            oracle::pin_from_metadata(&md),
        ),
    ] {
        assert_eq!(got.0, want.ino, "{name}: ino");
        assert_eq!(got.1, want.size, "{name}: size");
        assert_eq!(got.2, want.ctime, "{name}: ctime");
        assert_eq!(got, (live.1, live.2, live.3), "{name}: live");
    }
    // `pin_from_stat` over a raw fstat buffer agrees too.
    use std::os::fd::AsRawFd as _;
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    assert_eq!(unsafe { libc::fstat(file.as_raw_fd(), &mut stat) }, 0);
    let got = pin_from_stat(&stat);
    let want = oracle::pin_from_stat(&stat);
    assert_eq!(got.parts(), (want.ino, want.size, want.ctime));
    std::fs::remove_file(&path).ok();
}

/// One parsed `file_keys.txt` record.
#[derive(Debug)]
enum KeyRecord {
    Stat {
        dev: u64,
        ino: u64,
    },
    Makedev {
        major: u32,
        minor: u32,
        ino: u64,
    },
    Kernel {
        dev: u64,
        major: u64,
        minor: u64,
        ino: u64,
    },
    Row {
        major: u64,
        minor: u64,
        ino: u64,
    },
}

fn parse_keys_corpus() -> Vec<(KeyRecord, String, String)> {
    let text = include_str!("corpus/file_keys.txt");
    let mut records = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut words = line.split_whitespace();
        let kind = words.next().unwrap_or("");
        let fs = |words: &mut std::str::SplitWhitespace| words.next().unwrap_or("").to_string();
        let rest = |words: std::str::SplitWhitespace| words.collect::<Vec<_>>().join(" ");
        let record = match kind {
            "stat" => {
                let (dev, ino) = (
                    words.next().unwrap().parse().unwrap(),
                    words.next().unwrap().parse().unwrap(),
                );
                let fs = fs(&mut words);
                (KeyRecord::Stat { dev, ino }, fs, rest(words))
            }
            "makedev" => {
                let (major, minor, ino) = (
                    words.next().unwrap().parse().unwrap(),
                    words.next().unwrap().parse().unwrap(),
                    words.next().unwrap().parse().unwrap(),
                );
                let fs = fs(&mut words);
                (KeyRecord::Makedev { major, minor, ino }, fs, rest(words))
            }
            "kernel" => {
                let (dev, major, minor, ino) = (
                    words.next().unwrap().parse().unwrap(),
                    words.next().unwrap().parse().unwrap(),
                    words.next().unwrap().parse().unwrap(),
                    words.next().unwrap().parse().unwrap(),
                );
                let fs = fs(&mut words);
                (
                    KeyRecord::Kernel {
                        dev,
                        major,
                        minor,
                        ino,
                    },
                    fs,
                    rest(words),
                )
            }
            "row" => {
                let (major, minor, ino) = (
                    words.next().unwrap().parse().unwrap(),
                    words.next().unwrap().parse().unwrap(),
                    words.next().unwrap().parse().unwrap(),
                );
                let fs = fs(&mut words);
                (KeyRecord::Row { major, minor, ino }, fs, rest(words))
            }
            _ => panic!("corpus line {}: unknown kind {kind:?}", index + 1),
        };
        assert!(
            !record.1.is_empty(),
            "corpus line {}: missing fs",
            index + 1
        );
        assert!(
            !record.2.is_empty(),
            "corpus line {}: missing provenance",
            index + 1
        );
        records.push(record);
    }
    records
}

#[test]
fn corpus_keys_round_trip_and_match_live_layouts() {
    let records = parse_keys_corpus();
    assert!(!records.is_empty(), "the keys corpus must not be empty");
    for (record, fs, provenance) in &records {
        assert!(
            ["btrfs", "ext4", "overlay", "tmpfs"].contains(&fs.as_str()),
            "unknown fs {fs:?} ({provenance})"
        );
        match *record {
            KeyRecord::Stat { dev, ino } => {
                let key = StatFileId::from_word(dev, ino);
                assert_eq!((key.dev.word(), key.ino), (dev, ino), "{provenance}");
                // The word layout is the live glibc one.
                assert_eq!(
                    (u64::from(libc::major(dev)), u64::from(libc::minor(dev))),
                    (key.dev.decode().major, key.dev.decode().minor),
                    "{provenance}"
                );
            }
            KeyRecord::Makedev { major, minor, ino } => {
                let key = StatFileId::from_word(libc::makedev(major, minor), ino);
                assert_eq!(
                    key.dev.decode(),
                    MapsDev {
                        major: u64::from(major),
                        minor: u64::from(minor)
                    },
                    "{provenance}"
                );
            }
            KeyRecord::Kernel {
                dev,
                major,
                minor,
                ino,
            } => {
                let key = KernelFileId::from_word(dev, ino);
                assert_eq!((key.dev.word(), key.ino), (dev, ino), "{provenance}");
                // The word decodes to the record's own expected pair:
                // a mislabeled word fails at authoring time.
                assert_eq!(
                    (key.dev.decode().major, key.dev.decode().minor),
                    (major, minor),
                    "{provenance}"
                );
                // The kernel half agrees with the live manifest decode.
                let live = p11scope_manifest::maps::Device::from_kdev(dev);
                assert_eq!(
                    (live.major, live.minor),
                    (key.dev.decode().major, key.dev.decode().minor),
                    "{provenance}"
                );
            }
            KeyRecord::Row { major, minor, ino } => {
                let key = MapsFileKey::from_row(major, minor, ino);
                assert_eq!(
                    (key.dev.major, key.dev.minor, key.ino),
                    (major, minor, ino),
                    "{provenance}"
                );
                // The row shape is the live manifest `ObjectKey` shape.
                let live = p11scope_manifest::maps::ObjectKey {
                    device: p11scope_manifest::maps::Device { major, minor },
                    inode: ino,
                };
                assert_eq!(
                    (live.device.major, live.device.minor, live.inode),
                    (major, minor, ino)
                );
            }
        }
    }
}

#[test]
fn corpus_agree_diverge_shapes_match_the_trap() {
    // The like-for-like rule, pinned on recorded shapes (no live
    // filesystem assumption): ext4 and tmpfs agree across the stat and
    // maps renderings; btrfs and pre-6.8 overlay split.
    let agree = [
        // (st_dev word, maps pair): decode(stat) == maps.
        (libc::makedev(8, 1), (8u64, 1u64), "ext4"),
        (27, (0, 27), "tmpfs"),
    ];
    for (word, (major, minor), fs) in agree {
        assert_eq!(
            StatDev::from_word(word).decode(),
            MapsDev { major, minor },
            "{fs} must agree"
        );
    }
    let diverge = [
        // (st_dev word, maps pair): decode(stat) != maps.
        (37u64, (0u64, 35u64), "btrfs anon 0:37 vs fs 0:35"),
    ];
    for (word, (major, minor), why) in diverge {
        assert_ne!(
            StatDev::from_word(word).decode(),
            MapsDev { major, minor },
            "{why} must split"
        );
    }
    // The overlay split is fd-key vs maps-key (both pairs, pre-6.8).
    assert_ne!(
        MapsFileKey::from_row(0, 41, 56317450),
        MapsFileKey::from_row(0, 21, 56317450),
        "overlay fd key vs pre-6.8 backing rendering must split"
    );
    // ... while equal rows are equal keys.
    assert_eq!(
        MapsFileKey::from_row(0, 35, 45598),
        MapsFileKey::from_row(0, 35, 45598),
        "the btrfs collision key names one mapping"
    );
}

#[test]
fn corpus_change_pins_round_trip_and_rotations_detect() {
    let text = include_str!("corpus/file_change.txt");
    let mut pins = 0;
    let mut rotations = 0;
    for (index, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let words: Vec<&str> = line.split_whitespace().collect();
        match words[0] {
            "pin" => {
                let (ino, size, sec, nsec) = (
                    words[1].parse().unwrap(),
                    words[2].parse().unwrap(),
                    words[3].parse().unwrap(),
                    words[4].parse().unwrap(),
                );
                let pin = change::Pin::from_parts(ino, size, (sec, nsec));
                assert_eq!(pin.parts(), (ino, size, (sec, nsec)), "line {}", index + 1);
                pins += 1;
            }
            "rotation" => {
                let (ino, size, sec0, nsec0, sec1, nsec1) = (
                    words[1].parse().unwrap(),
                    words[2].parse().unwrap(),
                    words[3].parse().unwrap(),
                    words[4].parse().unwrap(),
                    words[5].parse().unwrap(),
                    words[6].parse().unwrap(),
                );
                let before = change::Pin::from_parts(ino, size, (sec0, nsec0));
                let after = change::Pin::from_parts(ino, size, (sec1, nsec1));
                assert_ne!(
                    before,
                    after,
                    "line {}: stepped ctime must detect",
                    index + 1
                );
                rotations += 1;
            }
            kind => panic!("corpus line {}: unknown kind {kind:?}", index + 1),
        }
    }
    assert!(pins > 0, "the change corpus must hold pins");
    assert!(rotations > 0, "the change corpus must hold rotations");
}

#[test]
fn self_mapped_maps_line_parses_to_the_live_ino() {
    // The live trap shape, end to end: mmap one page of a temp file,
    // find its maps line, and prove the parsed inode is the file's
    // own (so the parse below is not vacuous). The fixed
    // agree/diverge assertions live on the corpus test above.
    let (path, file) = key_tempfile("maps-live");
    use std::os::fd::AsRawFd as _;
    let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    let len = usize::try_from(page).unwrap_or(4096).max(1);
    let base = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            len,
            libc::PROT_READ,
            libc::MAP_PRIVATE,
            file.as_raw_fd(),
            0,
        )
    };
    assert_ne!(base, libc::MAP_FAILED);
    let addr = base as u64;
    let maps = std::fs::read_to_string("/proc/self/maps").unwrap();
    let mut found = None;
    for line in maps.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 6 {
            continue;
        }
        let (range, dev, ino) = (fields[0], fields[3], fields[4]);
        let Some((low, high)) = range.split_once('-') else {
            continue;
        };
        let (Ok(low), Ok(high)) = (u64::from_str_radix(low, 16), u64::from_str_radix(high, 16))
        else {
            continue;
        };
        if !(low <= addr && addr < high) {
            continue;
        }
        let Some((major, minor)) = dev.split_once(':') else {
            continue;
        };
        let (Ok(major), Ok(minor), Ok(ino)) = (
            u64::from_str_radix(major, 16),
            u64::from_str_radix(minor, 16),
            ino.parse::<u64>(),
        ) else {
            continue;
        };
        found = Some((major, minor, ino));
        break;
    }
    unsafe {
        libc::munmap(base, len);
    }
    let (major, minor, ino) = found.expect("the probe mapping must appear in /proc/self/maps");
    let md = file.metadata().unwrap();
    assert_eq!(
        ino,
        md.ino(),
        "the parsed line must be the file's own mapping"
    );
    // Both domains build from the live values and agree with the live
    // manifest shape.
    let maps_key = MapsFileKey::from_row(major, minor, ino);
    let stat_key = StatFileId::from_metadata(&md);
    assert_eq!(maps_key.ino, stat_key.ino);
    let live = p11scope_manifest::maps::ObjectKey {
        device: p11scope_manifest::maps::Device { major, minor },
        inode: ino,
    };
    assert_eq!(
        (live.device.major, live.device.minor),
        (maps_key.dev.major, maps_key.dev.minor)
    );
    std::fs::remove_file(&path).ok();
}
