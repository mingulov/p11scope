//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! The hooks in library files, and how they get out before somebody writes into
//! such a file.
//!
//! A hook in a file whose bytes are written over damages every program that loads
//! the new bytes. Looking at the file from time to time is too late. A lease on
//! the open file makes the writer wait in its `open` until the lease is given
//! back, so the hooks are gone before the first byte changes.
//!
//! The writer must never wait for the work of a capture. One thread answers for
//! all files. It only asks, gives back and notes, and never waits for a hook that
//! is being set or taken out: that is done by a thread for the one file. After
//! [`LONGEST_WAIT`] the lease is given back in any case. If p11scope is killed,
//! the kernel does both, but not always the hooks first; if it is stopped, the
//! kernel lets the writer go on after its own limit
//! (`/proc/sys/fs/lease-break-time`, 45 s).
//!
//! A file that somebody has open for writing gets no hooks, however long that
//! lasts: calls that are missing and named are better than a program that breaks.
//! See [`is_being_written`].
//!
//! There is not always a lease: it needs `CAP_LEASE` and a file system that has
//! leases. Without one the file is hooked all the same, and a change is seen after
//! it happened, by whoever asks for the bytes of the file.

use scopekit_hostenv::caps::{CAP_LEASE_BIT, drop_to_keep};
use std::any::Any;
use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd as _, RawFd};
use std::os::unix::fs::MetadataExt as _;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError, Weak, mpsc};
use std::time::{Duration, Instant, SystemTime};

/// A writer waits at most this long for the hooks of its file.
const LONGEST_WAIT: Duration = Duration::from_secs(10);
/// The leases are looked at this often also without a signal, and files without
/// one are tried again.
const ROUND: Duration = Duration::from_secs(1);
/// A file that is open for writing for longer is named: most are only being copied.
const LONG_WRITE: Duration = Duration::from_secs(5);

/// What keeps a hook set. It is only held; dropping it takes the hook out.
type Link = Box<dyn Any + Send>;
type Slot = Mutex<Option<Link>>;

/// One hook, or one group of them. Dropping it takes the hook out, if that has
/// not been done for a writer before.
pub struct Hook {
    slot: Arc<Slot>,
    /// After the slot: the lease goes when the last hook has gone.
    _file: Option<Arc<HookedFile>>,
}

impl Hook {
    /// A hook in a file that nobody writes over, such as p11scope's own.
    pub fn unguarded(link: impl Send + 'static) -> Self {
        Self {
            slot: Arc::new(Mutex::new(Some(Box::new(link)))),
            _file: None,
        }
    }

    /// Asks the link itself. `None` when the hook is out, or when it is held by
    /// something else than an `L`. A hook that has to leave for the writers of two
    /// files is one within the other.
    pub fn ask<L: 'static, R>(&self, question: impl FnOnce(&L) -> R) -> Option<R> {
        let link = lock(&self.slot);
        let link = link.as_ref()?;
        match link.downcast_ref::<Self>() {
            Some(inner) => inner.ask(question),
            None => link.downcast_ref().map(question),
        }
    }
}

/// The one who takes the hook out for a writer waits here until the kernel is done
/// with a hook that p11scope drops itself.
impl Drop for Hook {
    fn drop(&mut self) {
        drop(lock(&self.slot).take());
    }
}

/// A descriptor that keeps a hook set.
impl From<File> for Hook {
    fn from(link: File) -> Self {
        Self::unguarded(link)
    }
}

impl std::fmt::Debug for Hook {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str("Hook")
    }
}

/// An open library file with hooks in it.
pub struct HookedFile {
    file: Arc<File>,
    /// Is locked while a hook is set or taken out, which can last.
    hooks: Mutex<Hooks>,
    /// Is locked for moments only.
    lease: Mutex<Lease>,
    asks: Asks,
}

/// Reads the file: whether its bytes are not those that were hooked. When the
/// second one says so, a writer waits: then it stops, and the answer is yes.
pub type HasOtherBytes = Box<dyn Fn(&File, &dyn Fn() -> bool) -> bool + Send + Sync>;

/// What whoever has read the file knows and has to know about it.
pub struct Asks {
    pub has_other_bytes: HasOtherBytes,
    /// The hooks were taken out, or got none, because somebody writes into the
    /// file, so that it is read and hooked again, also if its bytes stay as they
    /// were. Told before the writer goes on where possible, and then with `true`:
    /// every call they saw is one of the old bytes.
    pub on_leave: Box<dyn Fn(bool) + Send + Sync>,
}

#[derive(Default)]
struct Hooks {
    all: Vec<Weak<Slot>>,
    have_left: bool,
}

#[derive(Default)]
struct Lease {
    is_held: bool,
    /// It was asked for before and not given.
    was_refused: bool,
    /// Since when the hooks have to leave.
    broken: Option<Instant>,
    /// For a moment there was no lease, and somebody may have written.
    had_a_gap: bool,
    /// A thread reads the file or takes the hooks out.
    has_worker: bool,
    /// The file is open for writing, and gets no hooks.
    has_to_wait: bool,
}

/// A file as the kernel numbers it: each opening of it has the same. The numbers
/// say which file it is only as long as somebody holds it open. ext4 and xfs give
/// those of a deleted file to the next new one, and `born` tells the two apart. A
/// write does not change it. Where a file system has no such time, a new file can
/// be taken for the deleted one, and is read once more.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileId {
    numbers: (u64, u64),
    born: Option<SystemTime>,
}

impl FileId {
    fn of(file: &File) -> Option<Self> {
        file.metadata().ok().map(|it| Self {
            numbers: (it.dev(), it.ino()),
            born: it.created().ok(),
        })
    }
}

/// A file that hooks left for a writer, or that got none because of him. Known
/// until there is a lease.
struct Written {
    file: FileId,
    /// Since when it is known to be open for writing.
    since: Option<Instant>,
    is_named: bool,
}

/// What the user has to know.
pub enum Notice<'a> {
    /// Files are hooked without a lease, for this reason. Once for each.
    NoLease(&'a io::Error),
    /// This file is open for writing for some time and has no hooks. Once for each
    /// file.
    OpenForWriting(&'a Path),
}

/// Before the first hook: whether writers may be held up at all, and who is told.
/// Without this there is no lease, and nobody is told.
pub fn set_up(may_wait: bool, tell: Tell) {
    let _ = SET_UP.set((may_wait, tell));
}
static SET_UP: OnceLock<(bool, Tell)> = OnceLock::new();
type Tell = fn(Notice<'_>);

fn tell(what: Notice<'_>) {
    if let Some((_, tell)) = SET_UP.get() {
        tell(what);
    }
}

struct Guard {
    files: Mutex<Vec<Known>>,
    thread: libc::pid_t,
    named: Mutex<Vec<Option<i32>>>,
    written: Mutex<Vec<Written>>,
}
static GUARD: OnceLock<Guard> = OnceLock::new();

struct Known {
    /// Where the open file is in memory: a record keeps it there.
    file: *const File,
    record: Weak<HookedFile>,
}
// SAFETY: the pointer is only compared.
unsafe impl Send for Known {}

impl Known {
    fn is_of(&self, file: &Arc<File>) -> bool {
        self.file == Arc::as_ptr(file) && self.record.strong_count() > 0
    }
}

fn nobody_may_wait() -> bool {
    !SET_UP.get().is_some_and(|(may_wait, _)| *may_wait)
}

fn lock<T>(it: &Mutex<T>) -> MutexGuard<'_, T> {
    // Every state between two statements is a safe one.
    it.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The record of an open file, which `asks` is for when it is a new one.
pub fn hooked_file(file: &Arc<File>, asks: Asks) -> Arc<HookedFile> {
    let new = |asks| {
        Arc::new(HookedFile {
            file: file.clone(),
            hooks: Mutex::default(),
            lease: Mutex::default(),
            asks,
        })
    };
    if nobody_may_wait() {
        return new(asks);
    }
    let guard = match guard() {
        Ok(guard) => guard,
        Err(why) => {
            tell(Notice::NoLease(&why));
            return new(asks);
        }
    };
    let mut files = lock(&guard.files);
    // No other record is looked into: the last hold of one must not be dropped
    // here, because its end takes this lock, too.
    let known = files.iter().find(|it| it.is_of(file));
    if let Some(known) = known.and_then(|it| it.record.upgrade()) {
        return known;
    }
    let made = new(asks);
    files.retain(|it| it.record.strong_count() > 0);
    files.push(Known {
        file: Arc::as_ptr(file),
        record: Arc::downgrade(&made),
    });
    drop(files);
    made.try_to_lease(guard);
    made
}

/// Whether somebody has this file open for writing. Until he closes it, it gets no
/// hooks, and what is read is not whole. [`HookedFile::hook`] refuses them, too;
/// this is for whoever has to choose before that. Where there can be no lease
/// nobody knows, and the answer is no.
pub fn is_being_written(file: &Arc<File>) -> bool {
    if nobody_may_wait() {
        return false;
    }
    let Ok(guard) = guard() else {
        return false;
    };
    // While this is locked nobody else begins or ends with the lease of `file`.
    let files = lock(&guard.files);
    let known = files.iter().find(|it| it.is_of(file));
    if let Some(known) = known.and_then(|it| it.record.upgrade()) {
        // Its end takes this lock.
        drop(files);
        return lock(&known.lease).has_to_wait;
    }
    match guard.lease(file) {
        Ok(()) => {
            give_back(file.as_raw_fd());
            false
        }
        Err(why) => guard.is_open_for_writing(file, &why),
    }
}

impl HookedFile {
    /// Sets a hook. `attach` runs while nobody can take the hooks out, so none is
    /// set after they left; then it is refused. So it is while the file is open
    /// for writing.
    pub fn hook<L: Send + 'static, E: From<io::Error>>(
        self: &Arc<Self>,
        attach: impl FnOnce() -> Result<L, E>,
    ) -> Result<Hook, E> {
        let mut hooks = lock(&self.hooks);
        let (is_broken, has_to_wait) = {
            let lease = lock(&self.lease);
            (lease.broken.is_some(), lease.has_to_wait)
        };
        // A writer that waits is not held up by more hooks.
        if hooks.have_left || is_broken || has_to_wait {
            let saw_nothing = hooks.all.is_empty();
            drop(hooks);
            if has_to_wait {
                (self.asks.on_leave)(saw_nothing);
            }
            return Err(io::Error::other("the file is being written over").into());
        }
        let slot = Arc::new(Slot::new(Some(Box::new(attach()?))));
        hooks.all.retain(|it| it.strong_count() > 0);
        hooks.all.push(Arc::downgrade(&slot));
        let file = Some(self.clone());
        Ok(Hook { slot, _file: file })
    }

    fn try_to_lease(&self, guard: &Guard) {
        let mut lease = lock(&self.lease);
        if lease.is_held || lease.broken.is_some() {
            return;
        }
        match guard.lease(&self.file) {
            Ok(()) => {
                lease.is_held = true;
                lease.has_to_wait = false;
                // The bytes were read while somebody could write.
                lease.had_a_gap = lease.was_refused || guard.was_written(&self.file);
                guard.forget(&self.file);
            }
            Err(why) => {
                lease.was_refused = true;
                lease.has_to_wait = guard.is_open_for_writing(&self.file, &why);
                if !lease.has_to_wait {
                    drop(lease);
                    guard.name(&why);
                }
            }
        }
    }

    /// Answers a writer that waits, or notes what has to be done first. Waits for
    /// nothing. Returns when to look again at the latest.
    fn look(self: &Arc<Self>, guard: &Guard, longest_wait: Duration) -> Duration {
        let fd = self.file.as_raw_fd();
        let mut lease = lock(&self.lease);
        let mut again = ROUND;
        if lease.is_held && !is_whole(fd) {
            if let Some(since) = lease.broken {
                again = longest_wait.saturating_sub(since.elapsed());
                if again.is_zero() {
                    give_back(fd);
                    lease.is_held = false;
                    again = ROUND;
                }
            } else if take_lease(fd, guard.thread).is_err() {
                // Refused, and the broken one is still there: the file is open for
                // writing. A writer counts as one before he waits. Another
                // p11scope that has not answered yet is a reason as well, and
                // cannot be told apart.
                lease.broken = Some(Instant::now());
                again = longest_wait;
            } else {
                // `touch` and others that open without waiting break the lease,
                // too, but cannot write: their open failed.
                give_back(fd);
                lease.is_held = take_lease(fd, guard.thread).is_ok();
                if lease.is_held {
                    lease.had_a_gap = true;
                } else {
                    // Somebody has it open for writing now.
                    lease.broken = Some(Instant::now());
                }
            }
        }
        if (lease.broken.is_some() || lease.had_a_gap) && !lease.has_worker {
            let file = self.clone();
            let thread = std::thread::Builder::new().name("p11scope-unhook".into());
            // Else in the next round.
            lease.has_worker = thread.spawn(move || file.work_on()).is_ok();
        }
        again.min(ROUND)
    }

    /// After a panic nobody knows how far the work came: the hooks leave, by the
    /// next worker.
    fn work_on(&self) {
        if catch_unwind(AssertUnwindSafe(|| self.work())).is_err() {
            let mut lease = lock(&self.lease);
            lease.broken.get_or_insert_with(Instant::now);
            lease.has_worker = false;
        }
    }

    /// Reads the file after a gap, and takes the hooks out where they have to
    /// leave. The hooks stay out, and this stays the last worker of the file.
    fn work(&self) {
        let mut is_other = false;
        loop {
            let mut lease = lock(&self.lease);
            if lease.broken.is_some() {
                // Nobody read the file after the gap.
                is_other |= lease.had_a_gap;
                break;
            }
            if !std::mem::take(&mut lease.had_a_gap) {
                lease.has_worker = false;
                return;
            }
            drop(lease);
            let is_enough = || lock(&self.lease).broken.is_some();
            if (self.asks.has_other_bytes)(&self.file, &is_enough) {
                is_other = true;
                lock(&self.lease).broken.get_or_insert_with(Instant::now);
            }
        }
        let mut hooks = lock(&self.hooks);
        hooks.have_left = true;
        if let Some(guard) = GUARD.get() {
            guard.note_written(&self.file);
        }
        while let Some(slot) = hooks.all.pop() {
            if let Some(slot) = slot.upgrade() {
                drop(lock(&slot).take());
            }
        }
        drop(hooks);
        let fd = self.file.as_raw_fd();
        // A lease that is still there kept everybody from writing until now.
        let in_time = !is_other && lock(&self.lease).is_held && is_there(fd);
        (self.asks.on_leave)(in_time);
        if std::mem::take(&mut lock(&self.lease).is_held) {
            give_back(fd);
        }
    }
}

/// The open file can live on without hooks, and its lease with it: nobody would
/// answer a writer any more.
impl Drop for HookedFile {
    fn drop(&mut self) {
        let lease = self.lease.get_mut().unwrap_or_else(PoisonError::into_inner);
        let Some(guard) = GUARD.get().filter(|_| lease.is_held) else {
            return;
        };
        let files = lock(&guard.files);
        // A new record of the same open file has the same lease.
        if !files.iter().any(|it| it.is_of(&self.file)) {
            give_back(self.file.as_raw_fd());
        }
    }
}

impl Guard {
    fn lease(&self, file: &File) -> io::Result<()> {
        let fd = file.as_raw_fd();
        // One that a record before this one left is broken: its writer is why there
        // is no new one, and waits for it.
        take_lease(fd, self.thread).inspect_err(|_| give_back(fd))
    }

    fn was_written(&self, file: &File) -> bool {
        let written = lock(&self.written);
        // Nearly always there is none, and the file is not asked.
        !written.is_empty()
            && FileId::of(file).is_some_and(|id| written.iter().any(|it| it.file == id))
    }

    /// Hooks left the file. The time begins with the first lease that is refused.
    fn note_written(&self, file: &File) {
        self.forget(file);
        let written = FileId::of(file).map(|file| Written {
            file,
            since: None,
            is_named: false,
        });
        lock(&self.written).extend(written);
    }

    fn forget(&self, file: &File) {
        let mut written = lock(&self.written);
        if !written.is_empty() {
            let id = FileId::of(file);
            written.retain(|it| Some(it.file) != id);
        }
    }

    /// Whether this is why there is no lease. No other reason keeps hooks out.
    fn is_open_for_writing(&self, file: &File, why: &io::Error) -> bool {
        if why.raw_os_error() != Some(libc::EAGAIN) {
            return false;
        }
        if !self.was_written(file) {
            self.note_written(file);
        }
        let id = FileId::of(file);
        let mut written = lock(&self.written);
        if let Some(it) = written.iter_mut().find(|it| Some(it.file) == id) {
            let is_long = it.since.get_or_insert_with(Instant::now).elapsed() >= LONG_WRITE;
            if is_long && !std::mem::replace(&mut it.is_named, true) {
                drop(written);
                tell(Notice::OpenForWriting(&path_of(file)));
            }
        }
        true
    }

    fn name(&self, why: &io::Error) {
        let mut named = lock(&self.named);
        if !named.contains(&why.raw_os_error()) {
            named.push(why.raw_os_error());
            drop(named);
            tell(Notice::NoLease(why));
        }
    }

    fn files(&self) -> Vec<Arc<HookedFile>> {
        let files = lock(&self.files);
        files.iter().filter_map(|it| it.record.upgrade()).collect()
    }
}

fn guard() -> io::Result<&'static Guard> {
    static STARTING: Mutex<()> = Mutex::new(());
    let _one = lock(&STARTING);
    if let Some(guard) = GUARD.get() {
        return Ok(guard);
    }
    let (tell, told) = mpsc::channel();
    std::thread::Builder::new()
        .name("p11scope-lease".into())
        .spawn(move || {
            let signals = block_signal();
            // Only the right for the leases, as long as files have hooks: the kernel
            // asks for it to take one, to take it again and to give it back. To look
            // who writes is no replacement. The kernel tells nobody that a file is
            // open for writing, and who finds out afterwards is too late: only a
            // lease makes the writer wait. What a thread reads about its own
            // process needs no right.
            let signals = signals.and_then(|it| drop_to_keep(1 << CAP_LEASE_BIT).map(|()| it));
            match signals {
                Err(why) => drop(tell.send(Err(why))),
                Ok(signals) => {
                    // SAFETY: takes nothing and cannot fail.
                    drop(tell.send(Ok(unsafe { libc::gettid() })));
                    watch(&signals);
                }
            }
        })?;
    let thread = told.recv().map_err(io::Error::other)??;
    Ok(GUARD.get_or_init(|| Guard {
        files: Mutex::default(),
        thread,
        named: Mutex::default(),
        written: Mutex::default(),
    }))
}

fn watch(signals: &libc::sigset_t) {
    let mut round = Instant::now();
    let mut wait = ROUND;
    loop {
        let time = libc::timespec {
            tv_sec: wait.as_secs() as _,
            tv_nsec: wait.subsec_nanos() as _,
        };
        // SAFETY: both structures live through the call, and no report is asked.
        unsafe { libc::sigtimedwait(signals, std::ptr::null_mut(), &time) };
        wait = ROUND;
        let Some(guard) = GUARD.get() else { continue };
        let files = guard.files();
        // One signal can stand for several files.
        for file in &files {
            wait = wait.min(file.look(guard, LONGEST_WAIT));
        }
        if round.elapsed() >= ROUND {
            round = Instant::now();
            for file in &files {
                file.try_to_lease(guard);
            }
        }
    }
}

/// The signal of a broken lease. By default it does nothing; the one that the
/// kernel takes when none is named (`SIGIO`) ends the program.
const SIGNAL: libc::c_int = libc::SIGURG;

fn block_signal() -> io::Result<libc::sigset_t> {
    // SAFETY: the set is plain data that `sigemptyset` fills in.
    unsafe {
        let mut signals: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut signals);
        libc::sigaddset(&mut signals, SIGNAL);
        match libc::pthread_sigmask(libc::SIG_BLOCK, &signals, std::ptr::null_mut()) {
            0 => Ok(signals),
            error => Err(io::Error::from_raw_os_error(error)),
        }
    }
}

const F_SETSIG: libc::c_int = 10;
const F_SETOWN_EX: libc::c_int = 15;
#[repr(C)]
struct Owner {
    kind: libc::c_int,
    id: libc::pid_t,
}
const ONE_THREAD: libc::c_int = 0;

/// Giving a lease back forgets the signal and its receiver, so both are named
/// each time, before the lease can be broken.
fn take_lease(fd: RawFd, thread: libc::pid_t) -> io::Result<()> {
    let owner = Owner {
        kind: ONE_THREAD,
        id: thread,
    };
    // SAFETY: `owner` lives through the call; the others pass numbers.
    let done = unsafe {
        libc::fcntl(fd, F_SETOWN_EX, &raw const owner) == 0
            && libc::fcntl(fd, F_SETSIG, SIGNAL) == 0
            && libc::fcntl(fd, libc::F_SETLEASE, libc::F_RDLCK) == 0
    };
    done.then_some(()).ok_or_else(io::Error::last_os_error)
}

/// As the kernel shows it now. Empty when it does not.
fn path_of(file: &File) -> PathBuf {
    std::fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd())).unwrap_or_default()
}

/// Whether nobody broke the lease.
fn is_whole(fd: RawFd) -> bool {
    // SAFETY: a question about an open descriptor, no memory is passed.
    unsafe { libc::fcntl(fd, libc::F_GETLEASE) == libc::F_RDLCK }
}

fn give_back(fd: RawFd) {
    // SAFETY: a number for an open descriptor. It fails only when the kernel took
    // the lease away before.
    unsafe { libc::fcntl(fd, libc::F_SETLEASE, libc::F_UNLCK) };
}

/// Whether the kernel still has the lease. It takes a broken one away after its own
/// limit, and the writer goes on.
fn is_there(fd: RawFd) -> bool {
    let own = std::fs::read_to_string(format!("/proc/self/fdinfo/{fd}"));
    own.is_ok_and(|own| own.lines().any(is_a_lease))
}

fn is_a_lease(line: &str) -> bool {
    line.starts_with("lock:") && line.split_whitespace().any(|word| word == "LEASE")
}

#[cfg(test)]
mod tests;
