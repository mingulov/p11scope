//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! With leases of the kernel: the owner of a file may take one without rights.

use super::*;
use std::fs::OpenOptions;
use std::io::Write as _;
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

const LONG: Duration = Duration::from_secs(5);

/// Is counted until it is dropped, which takes `slow`.
struct Set(Arc<AtomicUsize>, Duration);

impl Drop for Set {
    fn drop(&mut self) {
        std::thread::sleep(self.1);
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

fn with_leases() {
    set_up(true, |_| {});
}

fn asks() -> Asks {
    Asks {
        has_other_bytes: Box::new(|file, _| {
            let mut bytes = [0; 4];
            let length = std::os::unix::fs::FileExt::read_at(file, &mut bytes, 0);
            bytes[..length.unwrap()] != *b"old"
        }),
        on_leave: Box::new(|_| {}),
    }
}

struct Library {
    _dir: Arc<tempfile::TempDir>,
    path: PathBuf,
    hooked: Arc<HookedFile>,
    set: Arc<AtomicUsize>,
    told: Arc<AtomicUsize>,
    in_time: Arc<AtomicBool>,
}

impl Library {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("lib.so");
        std::fs::write(&path, "old").unwrap();
        Self::at(dir, path)
    }

    fn at(dir: tempfile::TempDir, path: PathBuf) -> Self {
        Self::opened(Arc::new(dir), path, asks().has_other_bytes)
    }

    /// As the next reading of the programs opens it.
    fn opened_again(&self) -> Self {
        self.opened_again_as(asks().has_other_bytes)
    }

    fn opened_again_as(&self, has_other_bytes: HasOtherBytes) -> Self {
        Self::opened(self._dir.clone(), self.path.clone(), has_other_bytes)
    }

    fn opened(dir: Arc<tempfile::TempDir>, path: PathBuf, has_other_bytes: HasOtherBytes) -> Self {
        with_leases();
        let file = Arc::new(File::open(&path).unwrap());
        let told = Arc::new(AtomicUsize::new(0));
        let tell = told.clone();
        let in_time = Arc::new(AtomicBool::new(false));
        let was_in_time = in_time.clone();
        let asks = Asks {
            on_leave: Box::new(move |in_time| {
                was_in_time.store(in_time, Ordering::SeqCst);
                tell.fetch_add(1, Ordering::SeqCst);
            }),
            has_other_bytes,
        };
        let hooked = hooked_file(&file, asks);
        Self {
            _dir: dir,
            path,
            hooked,
            set: Arc::default(),
            told,
            in_time,
        }
    }

    fn hook(&self, slow: Duration) -> io::Result<Hook> {
        self.hooked.hook(|| {
            self.set.fetch_add(1, Ordering::SeqCst);
            Ok::<_, io::Error>(Set(self.set.clone(), slow))
        })
    }

    fn set(&self) -> usize {
        self.set.load(Ordering::SeqCst)
    }

    fn told(&self) -> usize {
        self.told.load(Ordering::SeqCst)
    }

    fn has_lease(&self) -> bool {
        lock(&self.hooked.lease).is_held
    }
}

fn until(what: impl Fn() -> bool) {
    let end = Instant::now() + LONG;
    while !what() {
        assert!(Instant::now() < end, "it did not happen");
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// The writer's open returns only when no hook is left, and a hook that comes
/// later is refused. A second file keeps its hooks.
#[test]
fn hooks_are_gone_before_a_writer_goes_on() {
    let (library, other) = (Library::new(), Library::new());
    let slow = Duration::from_millis(30);
    let hooks = [(); 3].map(|()| library.hook(slow).unwrap());
    let kept = other.hook(slow).unwrap();
    assert!(library.has_lease() && other.has_lease());

    let mut writer = OpenOptions::new().write(true).open(&library.path).unwrap();
    assert_eq!(library.set(), 0, "a hook is still set");
    assert_eq!(library.told(), 1, "it is told before he writes");
    writer.write_all(b"new").unwrap();
    assert!(library.in_time.load(Ordering::SeqCst));
    assert!(library.hook(slow).is_err());
    assert_eq!((library.set(), other.set(), other.told()), (0, 1, 0));
    drop((hooks, kept));
    assert_eq!(other.set(), 0);
}

/// ext4 gives the number of a deleted file to the next new one. That the deleted
/// one was written says nothing about the new one: all calls before its first
/// write count.
#[test]
fn a_new_file_with_the_number_of_a_deleted_one_was_not_written() {
    with_leases();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("lib.so");
    std::fs::write(&path, "old").unwrap();
    let reading = scopekit_identity::file::reading::read_open_file(
        &File::open(&path).unwrap(),
    )
    .unwrap();
    let new = reading.identity();
    let born = reading
        .birth()
        .expect("this file system tells when a file was made");
    let deleted = scopekit_identity::file::keys::StatFileId::from_word(
        new.dev.word(),
        new.ino,
        Some(born - Duration::from_secs(1)),
    );
    lock(&guard().unwrap().written).push(Written {
        file: deleted,
        since: None,
        is_named: false,
    });

    let library = Library::at(dir, path);
    assert!(!lock(&library.hooked.lease).had_a_gap, "it was read whole");
    let _hook = library.hook(Duration::ZERO).unwrap();
    std::fs::write(&library.path, "new").unwrap();
    until(|| library.told() == 1);
    assert!(library.in_time.load(Ordering::SeqCst));
}

/// A write changes the bytes and the times of a file, not which file it is.
#[test]
fn a_written_file_is_the_same_file() {
    let library = Library::new();
    let before = file_id_of(&library.hooked.file);
    std::thread::sleep(Duration::from_millis(20));
    std::fs::write(&library.path, "other bytes, and more").unwrap();
    assert!(before.is_some());
    assert_eq!(file_id_of(&File::open(&library.path).unwrap()), before);
}

/// p11scope drops a hook itself, as at its end, and the kernel takes long: a
/// writer that comes meanwhile waits for that, too.
#[test]
fn a_writer_waits_for_a_hook_that_is_being_dropped() {
    let library = Library::new();
    let hook = library.hook(Duration::from_millis(300)).unwrap();
    std::thread::scope(|threads| {
        threads.spawn(move || drop(hook));
        // The slot is empty, or the link is still going.
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(library.set(), 1, "it went too fast for this test");
        drop(OpenOptions::new().write(true).open(&library.path).unwrap());
        assert_eq!(library.set(), 0, "a hook is still set");
    });
}

/// Hooks left for a writer. As long as he has the file open, a new opening of it
/// gets none, from nobody.
#[test]
fn no_hook_comes_back_before_the_writer_has_closed_the_file() {
    let library = Library::new();
    let first = library.hook(Duration::ZERO).unwrap();
    let writer = OpenOptions::new().write(true).open(&library.path).unwrap();
    until(|| library.told() == 1);

    let next = library.opened_again();
    assert!(is_being_written(&next.hooked.file));
    assert!(next.hook(Duration::ZERO).is_err());
    assert_eq!((next.set(), next.told()), (0, 1), "it has to be read again");
    drop((writer, first, next));

    let after = library.opened_again();
    assert!(!is_being_written(&after.hooked.file));
    let _hook = after.hook(Duration::ZERO).unwrap();
    assert!(after.has_lease() && after.set() == 1);
    // The bytes were read before there was a lease, so they are read once more.
    until(|| {
        let lease = lock(&after.hooked.lease);
        !lease.had_a_gap && !lease.has_worker
    });
    assert_eq!((after.set(), after.told()), (1, 0));
}

/// However long he has it open. It is named once.
#[test]
fn a_file_that_stays_open_for_writing_gets_no_hook() {
    let library = Library::new();
    drop(library.hook(Duration::ZERO).unwrap());
    let writer = OpenOptions::new().write(true).open(&library.path).unwrap();
    until(|| library.told() == 1);
    let next = library.opened_again();
    assert!(is_being_written(&next.hooked.file));
    let guard = GUARD.get().unwrap();
    let own = file_id_of(&library.hooked.file).unwrap();
    let is_named = |since: Option<Instant>| {
        let mut written = lock(&guard.written);
        let it = written.iter_mut().find(|it| it.file == own).unwrap();
        it.since = since.or(it.since);
        it.is_named
    };
    assert!(!is_named(Instant::now().checked_sub(100 * LONG_WRITE)));
    until(|| is_named(None));
    assert!(next.hook(Duration::ZERO).is_err() && next.set() == 0);
    drop(writer);
    assert!(!is_being_written(&library.opened_again().hooked.file));
}

/// A library that is being copied into place has no hooks yet, and gets none.
#[test]
fn a_new_file_that_is_being_written_gets_no_first_hook() {
    with_leases();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("lib.so");
    std::fs::write(&path, "old").unwrap();
    let mut writer = OpenOptions::new().write(true).open(&path).unwrap();
    assert!(is_being_written(&Arc::new(File::open(&path).unwrap())));
    let library = Library::at(dir, path);
    assert!(library.hook(Duration::ZERO).is_err() && !library.has_lease());
    assert_eq!((library.set(), library.told()), (0, 1), "it is read again");
    writer.write_all(b"new").unwrap();
    drop(writer);

    let after = library.opened_again_as(Box::new(|_, _| false));
    assert!(!is_being_written(&after.hooked.file));
    let _hook = after.hook(Duration::ZERO).unwrap();
    assert!(after.has_lease() && after.set() == 1);
}

/// A file is being read again after a gap: a writer does not wait for all of it.
#[test]
fn a_writer_does_not_wait_for_a_reading() {
    let library = Library::new();
    let reading = Arc::new(AtomicBool::new(false));
    let is_reading = reading.clone();
    let has_other_bytes = move |_: &File, is_enough: &dyn Fn() -> bool| {
        is_reading.store(true, Ordering::SeqCst);
        until(is_enough);
        true
    };
    let library = library.opened_again_as(Box::new(has_other_bytes));
    let _hook = library.hook(Duration::ZERO).unwrap();
    lock(&library.hooked.lease).had_a_gap = true;
    library.hooked.look(GUARD.get().unwrap(), LONG);
    until(|| reading.load(Ordering::SeqCst));
    let began = Instant::now();
    drop(OpenOptions::new().write(true).open(&library.path).unwrap());
    assert!(began.elapsed() < Duration::from_secs(2) && library.set() == 0);
    until(|| library.told() == 1);
    assert!(!library.in_time.load(Ordering::SeqCst), "nobody knows");
}

/// A link that panics while it goes does not leave the others in the file.
#[test]
fn a_panic_in_the_worker_does_not_end_the_work() {
    struct Panics(Arc<AtomicUsize>);
    impl Drop for Panics {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::SeqCst);
            panic!("this test wants it");
        }
    }
    let library = Library::new();
    let before = library.hook(Duration::ZERO).unwrap();
    let bad = library.hooked.hook(|| {
        library.set.fetch_add(1, Ordering::SeqCst);
        Ok::<_, io::Error>(Panics(library.set.clone()))
    });
    let after = library.hook(Duration::ZERO).unwrap();
    let began = Instant::now();
    drop(OpenOptions::new().write(true).open(&library.path).unwrap());
    assert_eq!(library.set(), 0);
    assert!(began.elapsed() < Duration::from_secs(4));
    drop((before, bad, after));
}

/// The writer had the file open when the record was made. A write through a mapping
/// can leave no new time, so the bytes are read when the lease comes.
#[test]
fn bytes_written_before_a_late_lease_are_not_missed() {
    let library = Library::new();
    let mut writer = OpenOptions::new().write(true).open(&library.path).unwrap();
    until(|| library.told() == 1);
    let next = library.opened_again();
    writer.write_all(b"new").unwrap();
    drop(writer);
    until(|| next.told() == 1);
    assert!(!next.in_time.load(Ordering::SeqCst));
    assert!(next.hook(Duration::ZERO).is_err() && next.set() == 0);
}

/// None of these can write into the file, and nobody waits for them.
#[test]
fn hooks_stay_when_nobody_writes() {
    let library = Library::new();
    let _hook = library.hook(Duration::ZERO).unwrap();
    std::fs::set_permissions(&library.path, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::read(&library.path).unwrap();
    std::fs::rename(&library.path, library.path.with_extension("old")).unwrap();
    std::fs::rename(library.path.with_extension("old"), &library.path).unwrap();
    // As `touch` opens it.
    let mut touch = OpenOptions::new();
    let touch = touch.write(true).custom_flags(libc::O_NONBLOCK);
    for _ in 0..3 {
        let refused = touch.open(&library.path).unwrap_err();
        assert_eq!(refused.raw_os_error(), Some(libc::EWOULDBLOCK));
        let fd = library.hooked.file.as_raw_fd();
        until(|| unsafe { libc::fcntl(fd, libc::F_GETLEASE) } == libc::F_RDLCK);
    }
    assert_eq!((library.set(), library.told()), (1, 0));
    std::fs::write(&library.path, "new").unwrap();
    assert_eq!(library.set(), 0, "the lease was taken again");
}

/// An attach that hangs, or hooks that go slowly: the writer goes on after the
/// limit, and the hooks leave as soon as they can.
#[test]
fn a_writer_waits_no_longer_than_the_limit() {
    let limit = Duration::from_millis(100);
    for attach_hangs in [true, false] {
        let library = Library::new();
        let slow = Duration::from_millis(if attach_hangs { 0 } else { 80 });
        let hooks: Vec<_> = (0..6).map(|_| library.hook(slow).unwrap()).collect();
        // Not the thread that watches all files: that one has the long limit.
        lock(&GUARD.get().unwrap().files).retain(|it| !it.is_of(&library.hooked.file));
        std::thread::scope(|threads| {
            let hanging = attach_hangs.then(|| lock(&library.hooked.hooks));
            let writer = threads.spawn(|| {
                let began = Instant::now();
                drop(OpenOptions::new().write(true).open(&library.path).unwrap());
                (began.elapsed(), library.set())
            });
            while !writer.is_finished() {
                let wait = library.hooked.look(GUARD.get().unwrap(), limit);
                std::thread::sleep(wait.min(Duration::from_millis(5)));
            }
            let (waited, set) = writer.join().unwrap();
            assert!(waited < Duration::from_secs(2) && set > 0, "{waited:?}");
            drop(hanging);
        });
        until(|| library.told() == 1);
        assert_eq!((library.set(), library.told()), (0, 1));
        assert!(!library.in_time.load(Ordering::SeqCst), "he wrote before");
        drop(hooks);
    }
}

/// Opens as somebody who does not wait: refused while there is a lease.
fn open_at_once(path: &PathBuf) -> io::Result<File> {
    let mut writer = OpenOptions::new();
    writer.write(true).custom_flags(libc::O_NONBLOCK).open(path)
}

/// The lease goes with the last hook, although the open file lives on. One open
/// file has one record.
#[test]
fn a_file_without_hooks_holds_up_nobody() {
    let library = Library::new();
    let hook = library.hook(Duration::ZERO).unwrap();
    let same = hooked_file(&library.hooked.file, asks());
    assert!(Arc::ptr_eq(&same, &library.hooked));
    drop(same);
    let kept = library.hooked.file.clone();
    let Library {
        path, hooked, _dir, ..
    } = library;
    drop(hooked);
    assert!(is_whole(kept.as_raw_fd()), "a hook is left");
    drop(hook);
    // The thread that watches can hold the record for a moment longer.
    until(|| open_at_once(&path).is_ok());
}

/// The end of a record does not take the lease of the next one along.
#[test]
fn a_new_record_of_an_open_file_keeps_its_lease() {
    let Library {
        path, hooked, _dir, ..
    } = Library::new();
    let file = hooked.file.clone();
    drop(hooked);
    std::thread::scope(|threads| {
        for _ in 0..4 {
            threads.spawn(|| {
                for _ in 0..2_000 {
                    let record = hooked_file(&file, asks());
                    // Another thread can have made it just now.
                    until(|| lock(&record.lease).is_held && is_whole(file.as_raw_fd()));
                }
            });
        }
    });
    // The thread that watches can hold the record for a moment longer.
    until(|| open_at_once(&path).is_ok());
}

/// Hooks are being set in one file, and a writer waits for it. Nobody who writes
/// into another file waits for that, and a third file gets its lease.
#[test]
fn a_slow_file_holds_up_no_other_writer() {
    let (slow, other) = (Library::new(), Library::new());
    let kept = other.hook(Duration::ZERO).unwrap();
    let (go_on, wait) = mpsc::channel::<()>();
    std::thread::scope(|threads| {
        let (hooked, path) = (&slow.hooked, &slow.path);
        let attach = threads.spawn(move || {
            hooked.hook(|| {
                wait.recv_timeout(LONG).ok();
                Ok::<_, io::Error>(())
            })
        });
        until(|| slow.hooked.hooks.try_lock().is_err());
        let writer = threads.spawn(move || OpenOptions::new().write(true).open(path).unwrap());
        until(|| lock(&slow.hooked.lease).broken.is_some());

        let began = Instant::now();
        drop(OpenOptions::new().write(true).open(&other.path).unwrap());
        assert!(began.elapsed() < Duration::from_secs(1) && other.set() == 0);
        let third = Library::new();
        assert!(third.has_lease() && !writer.is_finished());
        go_on.send(()).unwrap();
        writer.join().unwrap();
        attach.join().unwrap().unwrap();
    });
    until(|| slow.told() == 1);
    drop(kept);
}

/// `touch` breaks the lease, and before it is taken again somebody opens the
/// file, writes and closes it.
#[test]
fn a_write_while_the_lease_is_taken_again_is_not_missed() {
    for bytes in ["old", "new"] {
        let library = Library::new();
        let _hook = library.hook(Duration::ZERO).unwrap();
        let (fd, guard) = (library.hooked.file.as_raw_fd(), GUARD.get().unwrap());
        {
            let mut lease = lock(&library.hooked.lease);
            give_back(fd);
            std::fs::write(&library.path, bytes).unwrap();
            take_lease(fd, guard.thread).unwrap();
            lease.had_a_gap = true;
        }
        library.hooked.look(guard, LONG);
        until(|| {
            let lease = lock(&library.hooked.lease);
            lease.broken.is_some() || !lease.has_worker
        });
        let is_other = bytes == "new";
        until(|| library.told() == usize::from(is_other));
        assert!(!library.in_time.load(Ordering::SeqCst));
        assert_eq!(library.set(), usize::from(!is_other));
        assert_eq!(is_whole(fd), !is_other);
    }
}

/// Two openings of one file have hooks, as with two p11scope at once. The writer
/// waits for one after the other, and for a moment for nobody.
#[test]
fn a_writer_waits_for_all_openings_of_the_file() {
    for _ in 0..20 {
        let first = Library::new();
        let all = [first.opened_again(), first.opened_again(), first];
        let hooks: Vec<_> = (all.iter().zip([0, 5, 20]))
            .map(|(it, slow)| it.hook(Duration::from_millis(slow)).unwrap())
            .collect();
        drop(OpenOptions::new().write(true).open(&all[0].path).unwrap());
        assert_eq!(
            all.each_ref().map(Library::set),
            [0; 3],
            "a hook is still set"
        );
        drop(hooks);
    }
}

#[test]
fn a_lease_is_read_from_the_own_file() {
    assert!(is_a_lease(
        "lock:\t1: LEASE  BREAKING  UNLCK 4321 00:23:1234 0 EOF"
    ));
    assert!(!is_a_lease(
        "lock:\t1: POSIX  ADVISORY  WRITE 1 00:23:1234 0 EOF"
    ));
}
