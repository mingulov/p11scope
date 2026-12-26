//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov

use super::*;
use sha2::{Digest as _, Sha256};
use std::fs::{File, OpenOptions};
use std::io::Write as _;
use std::os::unix::fs::PermissionsExt as _;

struct Library {
    _folder: tempfile::TempDir,
    path: std::path::PathBuf,
    file: File,
    digest: String,
    proof: FileProof,
}

/// The step of a ctime on the filesystems the tests run on.
const TICK: Duration = Duration::from_millis(20);
const LONG: Duration = Duration::from_secs(30);

fn library(bytes: &[u8]) -> Library {
    let folder = tempfile::tempdir().unwrap();
    let path = folder.path().join("lib.so");
    std::fs::write(&path, bytes).unwrap();
    // Every later change gets another ctime.
    std::thread::sleep(TICK);
    let file = File::open(&path).unwrap();
    Library {
        _folder: folder,
        digest: scopekit_heldfile::hash::hex(&Sha256::digest(bytes)),
        proof: FileProof::new(pin_of(&file).unwrap()),
        path,
        file,
    }
}

impl Library {
    fn ask(&self) -> FileAnswer {
        self.proof.ask(&self.file, &self.digest, true).unwrap()
    }

    fn finish(&self) -> FileAnswer {
        let deadline = Instant::now() + LONG;
        self.proof
            .ask_until(&self.file, &self.digest, true, deadline)
            .unwrap()
    }

    fn chmod(&self, mode: u32) {
        std::fs::set_permissions(&self.path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    fn overwrite(&self, bytes: &[u8]) {
        let mut file = OpenOptions::new().write(true).open(&self.path).unwrap();
        file.write_all(bytes).unwrap();
    }
}

#[test]
fn new_metadata_with_the_same_bytes_is_the_same_file_after_a_second_reading() {
    let library = library(b"the same bytes");
    assert_eq!(library.ask(), FileAnswer::Proven);
    library.chmod(0o700);
    assert_eq!(
        library.ask(),
        FileAnswer::Reading,
        "metadata proves nothing"
    );
    assert!(!library.proof.stands(&library.file));
    assert_eq!(library.finish(), FileAnswer::Proven);
    assert!(library.proof.stands(&library.file));

    let second = library.path.with_extension("second");
    std::fs::hard_link(&library.path, &second).unwrap();
    assert_eq!(library.ask(), FileAnswer::Reading);
    assert_eq!(library.finish(), FileAnswer::Proven);
    std::fs::remove_file(&second).unwrap();
    assert_eq!(library.ask(), FileAnswer::Reading);
    assert_eq!(library.finish(), FileAnswer::Proven);
}

#[test]
fn other_bytes_of_equal_size_are_a_changed_file_for_good() {
    let library = library(b"old bytes");
    library.overwrite(b"new bytes");
    assert_eq!(library.ask(), FileAnswer::Reading);
    assert_eq!(library.finish(), FileAnswer::Changed);
    library.overwrite(b"old bytes");
    assert_eq!(library.finish(), FileAnswer::Changed);
}

#[test]
fn another_size_is_a_changed_file_at_once() {
    let library = library(b"old bytes");
    library.overwrite(b"new and longer bytes");
    assert_eq!(library.ask(), FileAnswer::Changed);
}

#[test]
fn a_large_file_is_read_in_steps_and_a_change_meanwhile_starts_again() {
    let bytes = vec![7u8; 64 * 1024 * 1024];
    let library = library(&bytes);
    library.chmod(0o700);
    assert_eq!(library.ask(), FileAnswer::Reading);
    std::thread::sleep(TICK);
    let at = |library: &Library| library.proof.standing().reading.as_ref().map(|one| one.at);
    assert_eq!(library.ask(), FileAnswer::Reading);
    let first = at(&library).expect("a reading");
    assert!(first > 0 && first < bytes.len() as u64, "{first}");
    // A byte changes in the part that was read already.
    let mut other = bytes.clone();
    other[0] = 8;
    library.overwrite(&other);
    assert_eq!(library.ask(), FileAnswer::Reading);
    assert_eq!(at(&library), Some(0));
    assert_eq!(library.finish(), FileAnswer::Changed);
}

#[test]
fn a_reading_waits_until_a_further_change_would_show() {
    let library = library(b"bytes");
    library.chmod(0o700);
    assert_eq!(library.ask(), FileAnswer::Reading);
    assert!(
        !library
            .proof
            .standing()
            .reading
            .as_ref()
            .unwrap()
            .may_start()
    );
    let whole_seconds = Reading::of(Pin::from_parts(1, 1, (1_000, 0)));
    std::thread::sleep(TICK);
    assert!(
        library
            .proof
            .standing()
            .reading
            .as_ref()
            .unwrap()
            .may_start()
    );
    assert!(!whole_seconds.may_start());
}

/// On a filesystem that keeps whole seconds the last wait of a capture is long
/// enough to begin the reading and to finish one of usual size.
#[test]
fn the_last_wait_has_time_for_a_file_with_whole_seconds() {
    let reading = Reading::of(Pin::from_parts(1, 1, (1_000, 0)));
    assert!(reading.starts_at() + SOON <= reading.since + LAST_READING_TIME);
}

/// Nobody saw other bytes, so it is not called changed. It is not proven any
/// more either, whatever the metadata says later.
#[test]
fn a_file_that_cannot_be_read_is_not_called_changed() {
    let mut library = library(b"the bytes");
    // `fstat` works on it, reading does not.
    library.file = OpenOptions::new().write(true).open(&library.path).unwrap();
    library.chmod(0o700);
    assert_eq!(library.ask(), FileAnswer::Reading);
    assert_eq!(library.finish(), FileAnswer::Unreadable);
    assert_eq!(library.ask(), FileAnswer::Unreadable);
    assert!(!library.proof.stands(&library.file));
}

#[test]
fn without_a_digest_or_on_overlayfs_new_metadata_is_a_changed_file() {
    for (digest, readable_again) in [(true, false), (false, true)] {
        let library = library(b"bytes");
        library.chmod(0o700);
        let digest = if digest { library.digest.as_str() } else { "" };
        let answer = library.proof.ask(&library.file, digest, readable_again);
        assert_eq!(answer, Ok(FileAnswer::Changed));
    }
}

#[test]
fn all_copies_get_one_answer() {
    let library = library(b"old bytes");
    let copy = library.proof.clone();
    library.chmod(0o700);
    assert_eq!(library.finish(), FileAnswer::Proven);
    assert!(copy.stands(&library.file));
    library.overwrite(b"new bytes");
    assert_eq!(library.finish(), FileAnswer::Changed);
    assert_eq!(
        copy.ask(&library.file, &library.digest, true),
        Ok(FileAnswer::Changed)
    );
}

#[test]
fn another_opening_that_read_the_same_bytes_is_the_second_reading() {
    let library = library(b"bytes");
    library.chmod(0o700);
    assert_eq!(library.ask(), FileAnswer::Reading);
    library.proof.read_elsewhere(pin_of(&library.file).unwrap());
    assert_eq!(library.ask(), FileAnswer::Proven);
    // An older look takes nothing back.
    library.proof.read_elsewhere(Pin::from_parts(1, 5, (0, 1)));
    assert_eq!(library.ask(), FileAnswer::Proven);
}

/// `cargo test … -- --ignored --nocapture` prints how long the answer takes.
#[test]
#[ignore = "measurement: reads a 200 MB file"]
fn time_from_a_change_to_the_answer() {
    for megabytes in [2, 200] {
        let library = library(&vec![5u8; megabytes * 1024 * 1024]);
        let started = Instant::now();
        library.chmod(0o700);
        assert_eq!(library.finish(), FileAnswer::Proven);
        eprintln!("{megabytes} MB: {:?}", started.elapsed());
    }
}

/// Files that are never settled share the wait: a hundred of them take as
/// long as one, and each is asked.
#[test]
fn many_files_share_one_wait() {
    let asked = std::cell::RefCell::new(std::collections::BTreeSet::new());
    let began = Instant::now();
    let answers = answers_by(0..100, began + SOON, |file: i32, _| {
        asked.borrow_mut().insert(file);
        Ok(FileAnswer::Reading)
    });
    assert!(began.elapsed() < SOON * 10, "{:?}", began.elapsed());
    assert_eq!((answers.len(), asked.borrow().len()), (100, 100));
}

/// A library that is touched again before every reading is proven in each of
/// them, because a reading waits for it.
#[test]
fn a_file_touched_before_every_reading_is_proven_in_each() {
    let library = library(&[7; 1 << 20]);
    for mode in [0o700, 0o755, 0o711] {
        library.chmod(mode);
        let answers = answers_by([0], Instant::now() + LONG, |_, time| {
            library
                .proof
                .ask_for(&library.file, &library.digest, true, time)
        });
        assert_eq!(answers[&0], Ok(FileAnswer::Proven));
    }
}

#[test]
fn a_look_without_time_reads_nothing() {
    let library = library(b"the bytes");
    library.chmod(0o700);
    for _ in 0..3 {
        let look = library
            .proof
            .ask_for(&library.file, &library.digest, true, Duration::ZERO);
        assert_eq!(look, Ok(FileAnswer::Reading));
        std::thread::sleep(TICK);
    }
    assert_eq!(library.ask(), FileAnswer::Proven);
}

/// Where metadata cannot name one file, a new mode is a changed file for a new
/// hook. The hooks that are in it only ask for its bytes, which are read in
/// steps and once.
#[test]
fn the_bytes_are_asked_apart_where_metadata_is_no_proof() {
    let bytes = vec![7; 3 << 20];
    let library = library(&bytes);
    let look = |time| {
        library
            .proof
            .ask_bytes(&library.file, &library.digest, false, time)
            .unwrap()
    };
    assert_eq!(look(Duration::ZERO), FileAnswer::Proven);
    library.chmod(0o700);
    assert_eq!(
        look(Duration::ZERO),
        FileAnswer::Reading,
        "one step of many"
    );
    let start = Instant::now();
    while look(STEP_TIME) == FileAnswer::Reading {
        assert!(start.elapsed() < LONG);
    }
    assert_eq!(look(Duration::ZERO), FileAnswer::Proven, "not read again");
    let own = library.proof.ask(&library.file, &library.digest, false);
    assert_eq!(
        own,
        Ok(FileAnswer::Changed),
        "a new hook needs another proof"
    );

    std::thread::sleep(TICK);
    library.overwrite(b"x");
    while look(STEP_TIME) == FileAnswer::Reading {
        assert!(start.elapsed() < LONG);
    }
    assert_eq!(look(Duration::ZERO), FileAnswer::Changed);
}
