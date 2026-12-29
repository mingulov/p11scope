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

fn asks() -> Asks {
    Asks {
        has_other_bytes: Box::new(|file| {
            let mut bytes = [0; 4];
            let length = std::os::unix::fs::FileExt::read_at(file, &mut bytes, 0);
            bytes[..length.unwrap()] != *b"old"
        }),
        on_leave: Box::new(|_| {}),
    }
}

struct Library {
    _dir: tempfile::TempDir,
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
            ..asks()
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
    writer.write_all(b"new").unwrap();
    until(|| library.told() == 1);
    assert!(library.in_time.load(Ordering::SeqCst));
    assert!(library.hook(slow).is_err());
    assert_eq!((library.set(), other.set(), other.told()), (0, 1, 0));
    drop((hooks, kept));
    assert_eq!(other.set(), 0);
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

/// The file is open for writing: a lease as soon as the writer has closed it.
#[test]
fn a_file_that_was_open_for_writing_gets_its_lease_later() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("lib.so");
    let writer = File::create(&path).unwrap();
    let file = Arc::new(File::open(&path).unwrap());
    let hooked = hooked_file(&file, asks());
    let set = Arc::new(AtomicUsize::new(1));
    let hook = hooked.hook(|| Ok::<_, io::Error>(Set(set.clone(), Duration::ZERO)));
    assert!(!lock(&hooked.lease).is_held);
    drop(writer);
    until(|| lock(&hooked.lease).is_held);
    drop(OpenOptions::new().write(true).open(&path).unwrap());
    assert_eq!(set.load(Ordering::SeqCst), 0);
    drop(hook);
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

#[test]
fn a_waiting_writer_is_read_from_the_list_of_locks() {
    let own = "lock:\t1: LEASE  BREAKING  UNLCK 4321 00:23:1234 0 EOF";
    assert_eq!(leased_file(own), Some("00:23:1234"));
    assert_eq!(
        leased_file("lock:\t1: POSIX  ADVISORY  WRITE 1 00:23:1234 0 EOF"),
        None
    );
    let locks = "1: POSIX  ADVISORY  WRITE 7 00:23:1234 0 EOF\n\
                 1: -> POSIX  ADVISORY  WRITE 8 00:23:1234 0 EOF\n\
                 2: LEASE  BREAKING  UNLCK 4321 00:23:1234 0 EOF\n\
                 3: LEASE  BREAKING  UNLCK 4321 00:23:99 0 EOF\n\
                 3: -> LEASE  BREAKER   WRITE 4400 <none>:0 0 EOF\n\
                 3:  -> LEASE  BREAKER   WRITE 4401 <none>:0 0 EOF\n";
    assert!(is_awaited(locks, "00:23:99"));
    assert!(!is_awaited(locks, "00:23:1234"));
}
