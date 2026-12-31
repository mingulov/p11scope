//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//!
//! `scopekit_identity::file::{keys, change}` on recorded numbers
//! (`corpus/file_keys.txt`, `corpus/file_change.txt`: live btrfs and tmpfs
//! captures, the overlay `(0,41)`/`(0,21)` split, the `(8,1)` ext4 key) and
//! on live files.

use scopekit_identity::dev::StatDev;
use scopekit_identity::file::change;
use scopekit_identity::file::change::{pin_from_metadata, pin_from_stat, pin_of, pin_of_fd};
use scopekit_identity::file::keys::{KernelFileId, StatFileId};
use scopekit_identity::file::map_files::{MapFilesDir, map_files_identity, self_mapped_file};
use scopekit_identity::file::reading::{read_open_file, read_path};
use scopekit_procfs::maps::{Device, ObjectKey, parse_maps};
use std::os::unix::fs::MetadataExt as _;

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

#[test]
fn stat_from_stat_matches_the_metadata_shape() {
    let (path, file) = key_tempfile("stat-stat");
    use std::os::fd::AsRawFd as _;
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    assert_eq!(unsafe { libc::fstat(file.as_raw_fd(), &mut stat) }, 0);
    let from_stat = StatFileId::from_stat(&stat);
    let owned = read_path(&path).unwrap().identity();
    // A `stat` buffer carries no birth, so it meets the owner reading
    // on the bare numbers, and fully only where the owner knows none.
    assert_eq!(from_stat.bare_numbers(), owned.bare_numbers());
    assert_eq!(from_stat.dev.word(), stat.st_dev);
    assert_eq!(from_stat.ino, stat.st_ino);
    assert_eq!(
        from_stat,
        StatFileId::from_word(stat.st_dev, stat.st_ino, None)
    );
    assert_eq!(
        from_stat == owned,
        read_path(&path).unwrap().birth().is_none()
    );
    std::fs::remove_file(&path).ok();
}

#[test]
fn every_way_to_read_a_pin_gives_the_live_numbers() {
    use std::os::fd::{AsFd as _, AsRawFd as _};
    let (path, file) = key_tempfile("pin-live");
    let md = file.metadata().unwrap();
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    assert_eq!(unsafe { libc::fstat(file.as_raw_fd(), &mut stat) }, 0);
    for (name, pin) in [
        ("pin_of", pin_of(&file).unwrap()),
        ("pin_of_fd", pin_of_fd(file.as_fd()).unwrap()),
        ("pin_from_metadata", pin_from_metadata(&md)),
        ("pin_from_stat", pin_from_stat(&stat)),
    ] {
        let live = (md.ino(), md.len(), (md.ctime(), md.ctime_nsec()));
        assert_eq!(pin.parts(), live, "{name}");
    }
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
                let key = StatFileId::from_word(dev, ino, None);
                assert_eq!((key.dev.word(), key.ino), (dev, ino), "{provenance}");
                // The word layout is the live glibc one.
                assert_eq!(
                    (u64::from(libc::major(dev)), u64::from(libc::minor(dev))),
                    (key.dev.decode().major, key.dev.decode().minor),
                    "{provenance}"
                );
            }
            KeyRecord::Makedev { major, minor, ino } => {
                let key = StatFileId::from_word(libc::makedev(major, minor), ino, None);
                assert_eq!(
                    key.dev.decode(),
                    Device {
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
            }
            KeyRecord::Row { major, minor, ino } => {
                // The row as `/proc/<pid>/maps` prints it.
                let line = format!("1000-2000 r-xp 0 {major:02x}:{minor:02x} {ino} /x\n");
                let entry = parse_maps(line.as_bytes()).unwrap().remove(0);
                assert_eq!(
                    ObjectKey::of(&entry),
                    ObjectKey::from_row(major, minor, ino),
                    "{provenance}"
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
            Device { major, minor },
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
            Device { major, minor },
            "{why} must split"
        );
    }
    // The overlay split is fd-key vs maps-key (both pairs, pre-6.8).
    assert_ne!(
        ObjectKey::from_row(0, 41, 56317450),
        ObjectKey::from_row(0, 21, 56317450),
        "overlay fd key vs pre-6.8 backing rendering must split"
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

/// Every way to read one mapped file's identity gives the same value:
/// held file, path, `map_files` by path, `map_files` through a held
/// directory, and a self-mapping. The type's guarantee, on both builds.
#[test]
fn every_way_to_read_a_mapped_file_agrees() {
    let maps = std::fs::read("/proc/self/maps").unwrap();
    let entries = parse_maps(&maps).unwrap();
    let live = entries.iter().find(|entry| {
        entry.inode != 0
            && entry
                .raw_path
                .as_ref()
                .is_some_and(|path| path.first() == Some(&b'/') && !path.ends_with(b"(deleted)"))
    });
    let Some(live) = live else {
        eprintln!("no live file mapping in /proc/self/maps; nothing to compare");
        return;
    };
    let pid = std::process::id();
    let Ok(dir) = MapFilesDir::open(pid) else {
        eprintln!("map_files needs more privilege here; nothing to compare");
        return;
    };
    let (Ok(through_dir), Ok(through_entry)) = (
        dir.identity(live.start, live.end),
        map_files_identity(pid, live.start, live.end),
    ) else {
        eprintln!("map_files needs more privilege here; nothing to compare");
        return;
    };
    assert_eq!(
        through_dir, through_entry,
        "the directory reader meets the entry reader, birth included"
    );
    let path = String::from_utf8_lossy(live.raw_path.as_ref().unwrap()).into_owned();
    let Ok(meta) = std::fs::metadata(&path) else {
        return;
    };
    if through_dir.bare_numbers() != (meta.dev(), meta.ino()) {
        eprintln!("the mapping's file changed mid-test; nothing to compare");
        return;
    }
    assert_eq!(
        through_dir,
        read_path(path.as_ref()).unwrap().identity(),
        "the directory reader names the file's own birth"
    );
    let opened = std::fs::File::open(&path).unwrap();
    assert_eq!(
        read_open_file(&opened).unwrap().identity(),
        through_dir,
        "the held file names the same identity as its mapping"
    );
    let mut noted = false;
    match self_mapped_file(&opened, &mut || noted = true) {
        Ok(mapped) => assert_eq!(
            mapped.identity, through_dir,
            "the self-mapping names the same file"
        ),
        Err(error) => eprintln!("self-mapping unavailable here ({error}); noted={noted}"),
    }
}
