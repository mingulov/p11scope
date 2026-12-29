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
//! the kernel does both; if it is stopped, the kernel lets the writer go on after
//! its own limit (`/proc/sys/fs/lease-break-time`, 45 s).
//!
//! There is not always a lease: it needs `CAP_LEASE`, a file system that has
//! leases, and a file that nobody has open for writing. Then the change is seen
//! after it happened, by whoever asks for the bytes of the file.

use scopekit_hostenv::caps::{CAP_DAC_READ_SEARCH_BIT, CAP_LEASE_BIT, drop_to_keep};
use std::any::Any;
use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd as _, RawFd};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError, Weak, mpsc};
use std::time::{Duration, Instant};

/// A writer waits at most this long for the hooks of its file.
const LONGEST_WAIT: Duration = Duration::from_secs(10);
/// The leases are looked at this often also without a signal, and files without
/// one are tried again.
const ROUND: Duration = Duration::from_secs(1);
/// So many tries go by before a file without a lease is named: a file that was
/// just written can still be open.
const TRIES: u32 = 5;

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
    /// something else than an `L`.
    pub fn ask<L: 'static, R>(&self, question: impl FnOnce(&L) -> R) -> Option<R> {
        lock(&self.slot).as_ref()?.downcast_ref().map(question)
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

/// What whoever has read the file knows and has to know about it.
pub struct Asks {
    /// Reads the file: whether its bytes are not those that were hooked.
    pub has_other_bytes: Box<dyn Fn(&File) -> bool + Send + Sync>,
    /// The hooks were taken out because somebody writes into the file, so that
    /// it is read and hooked again, also if its bytes stay as they were. Told
    /// before the writer goes on where possible, and then with `true`: every call
    /// they saw is one of the old bytes.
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
    refused: u32,
    /// Since when the hooks have to leave.
    broken: Option<Instant>,
    /// For a moment there was no lease, and somebody may have written.
    had_a_gap: bool,
    /// A thread reads the file or takes the hooks out.
    has_worker: bool,
}

/// Before the first hook: whether writers may be held up at all, and what is
/// called once for each reason why files have no lease. Without this there are
/// leases, and nobody is told.
pub fn set_up(may_wait: bool, tell: Tell) {
    let _ = SET_UP.set((may_wait, tell));
}
static SET_UP: OnceLock<(bool, Tell)> = OnceLock::new();
type Tell = fn(&io::Error);

fn tell(why: &io::Error) {
    if let Some((_, tell)) = SET_UP.get() {
        tell(why);
    }
}

struct Guard {
    files: Mutex<Vec<Known>>,
    thread: libc::pid_t,
    named: Mutex<Vec<Option<i32>>>,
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
    if SET_UP.get().is_some_and(|(may_wait, _)| !may_wait) {
        return new(asks);
    }
    let guard = match guard() {
        Ok(guard) => guard,
        Err(why) => {
            tell(&why);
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

impl HookedFile {
    /// Sets a hook. `attach` runs while nobody can take the hooks out, so none is
    /// set after they left; then it is refused.
    pub fn hook<L: Send + 'static, E: From<io::Error>>(
        self: &Arc<Self>,
        attach: impl FnOnce() -> Result<L, E>,
    ) -> Result<Hook, E> {
        let mut hooks = lock(&self.hooks);
        // A writer that waits is not held up by more hooks.
        if hooks.have_left || lock(&self.lease).broken.is_some() {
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
        match take_lease(self.file.as_raw_fd(), guard.thread) {
            Ok(()) => lease.is_held = true,
            Err(error) => {
                // One that a record before this one left is broken: its writer is
                // why there is no new one, and waits for it.
                give_back(self.file.as_raw_fd());
                lease.refused = lease.refused.saturating_add(1);
                let may_be_a_moment = error.raw_os_error() == Some(libc::EAGAIN);
                let is_named = lease.refused >= TRIES || !may_be_a_moment;
                drop(lease);
                if is_named {
                    guard.name(&error);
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
            // The question waited for the kernel to put a writer on the list.
            if let Some(since) = lease.broken {
                again = longest_wait.saturating_sub(since.elapsed());
                if again.is_zero() {
                    give_back(fd);
                    lease.is_held = false;
                    again = ROUND;
                }
            } else if somebody_may_write(fd) {
                lease.broken = Some(Instant::now());
                again = longest_wait;
            } else {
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
            lease.has_worker = thread.spawn(move || file.work()).is_ok();
        }
        again.min(ROUND)
    }

    /// Reads the file after a gap, and takes the hooks out where they have to
    /// leave. The hooks stay out, and this stays the last worker of the file.
    fn work(&self) {
        let mut is_other = false;
        loop {
            let mut lease = lock(&self.lease);
            if lease.broken.is_some() {
                break;
            }
            if !std::mem::take(&mut lease.had_a_gap) {
                lease.has_worker = false;
                return;
            }
            drop(lease);
            if (self.asks.has_other_bytes)(&self.file) {
                is_other = true;
                lock(&self.lease).broken.get_or_insert_with(Instant::now);
            }
        }
        let mut hooks = lock(&self.hooks);
        hooks.have_left = true;
        for slot in std::mem::take(&mut hooks.all) {
            if let Some(slot) = slot.upgrade() {
                drop(lock(&slot).take());
            }
        }
        drop(hooks);
        let fd = self.file.as_raw_fd();
        // A lease that is still there kept everybody from writing until now.
        let in_time = !is_other && lock(&self.lease).is_held && file_of_lease(fd).is_ok();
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
    fn name(&self, why: &io::Error) {
        let mut named = lock(&self.named);
        if !named.contains(&why.raw_os_error()) {
            named.push(why.raw_os_error());
            drop(named);
            tell(why);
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
            // It needs a right for the leases and one to read about itself where
            // p11scope runs with file capabilities.
            let rights = (1 << CAP_LEASE_BIT) | (1 << CAP_DAC_READ_SEARCH_BIT);
            let signals = signals.and_then(|it| drop_to_keep(rights).map(|()| it));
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
    }))
}

fn watch(signals: &libc::sigset_t) {
    let mut round = Instant::now();
    let mut wait = ROUND;
    loop {
        let time = libc::timespec {
            tv_sec: wait.as_secs() as libc::time_t,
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

/// Whether somebody waits to write into the file of a broken lease. `touch` and
/// others that open without waiting break it, too, but cannot write: their open
/// failed. Yes also when that cannot be seen.
fn somebody_may_write(fd: RawFd) -> bool {
    let is_waiting = || -> io::Result<bool> {
        // Elsewhere the list leaves out programs outside the container.
        let own = std::fs::read_link("/proc/self/ns/pid")?;
        let is_host = own.as_os_str() == "pid:[4026531836]";
        let file = file_of_lease(fd)?;
        Ok(!is_host || is_awaited(&std::fs::read_to_string("/proc/locks")?, &file))
    };
    is_waiting().unwrap_or(true)
}

/// The file as the list of locks names it. An error when there is no lease on it
/// any more: the kernel took it away, and the writer went on.
fn file_of_lease(fd: RawFd) -> io::Result<String> {
    let own = std::fs::read_to_string(format!("/proc/self/fdinfo/{fd}"))?;
    let file = own.lines().find_map(leased_file);
    file.map(str::to_owned)
        .ok_or_else(|| io::ErrorKind::NotFound.into())
}

/// Whether somebody waits for a lease on `file`. Those who wait stand below the
/// line of the lease, with an arrow and without the file.
fn is_awaited(locks: &str, file: &str) -> bool {
    let mut is_below = false;
    locks.lines().any(|line| {
        let waits = line.contains("->");
        if !waits {
            is_below = leased_file(line) == Some(file);
        }
        waits && is_below
    })
}

/// The `major:minor:inode` in the line of a lease.
fn leased_file(line: &str) -> Option<&str> {
    let mut words = line.split_whitespace();
    words.find(|word| *word == "LEASE")?;
    words.find(|word| word.split(':').count() == 3)
}

#[cfg(test)]
mod tests;
