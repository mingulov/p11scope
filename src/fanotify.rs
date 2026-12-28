//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Kernel file-open learning (learn-file lane, C2-FD): a fanotify drain
//! watches every open on every real filesystem, proves at most once per
//! file whether the opened bytes export a PKCS#11 entry point, and hands
//! provider-positive files — already held open, so the exact bytes survive
//! the loading process — to the engine for pin/prove/attach through the
//! existing pre-arm path. No BPF changes, no alive window, no vendor or
//! path lists. Event fds, pidfds and readlink strings of files that fail
//! the provider test never leave this module.

use crate::process::LoaderPid;
use scopekit_identity::Stamp;
use scopekit_process::{pid_of_pidfd, pidfd_exited};
use scopekit_procfs::metered;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::io::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, SyncSender};
use std::sync::{Arc, Mutex};

use self::drain_ctx::*;
use self::drain_loop::*;
pub(crate) use self::elf_providers::*;
pub(crate) use self::group_events::*;
pub(crate) use self::learn_cache::*;
pub(crate) use self::learner::*;
pub(crate) use self::mounts::*;
use self::remark::*;

mod drain_ctx;
mod drain_loop;
mod elf_providers;
mod group_events;
mod learn_cache;
mod learner;
mod mounts;
mod remark;

/// Per-capture cap on staged learned files (spike C2 plan): beyond it the
/// engine refuses loudly with the aggregate cap gap, never silently.
pub(crate) const LEARNED_FILES_PER_CAPTURE_CAP: usize = 32;

/// Bound on the drain's per-file decision cache: negatives past the cap are
/// forgotten (a re-check is just work), staged providers never are. Sized
/// for a busy desktop's working set of distinct opened files (a build
/// tree, a mail store, a package cache): a cap below that set clears the
/// negatives every few thousand opens and turns every repeat open back
/// into a full check, which is what lets the finite kernel queue
/// overflow under ordinary churn. One entry is a 40-byte key plus a bool.
pub(crate) const LEARN_CACHE_CAP: usize = 65536;

/// Channel depth between the drain thread and the engine: the drain blocks
/// past it, so overload degrades to kernel queue overflow (a named gap),
/// never to silent loss.
const LEARN_CHANNEL_DEPTH: usize = 64;

/// Bound on learner workers that open mounts: the arming mark pass and
/// the end-of-capture drain join each wait at most this long. A hung
/// mount (unreachable NFS/CIFS, dead FUSE) must never wedge the start
/// before `capturing:` or the report at the end. On timeout the worker
/// is detached and the loss is reported so the engine files the named
/// overflow/unavailable gap.
const LEARN_WORKER_BOUND: std::time::Duration = std::time::Duration::from_secs(1);

/// The bound that applies here. In a test no such time limit runs out: on a
/// busy machine learning would be given up, or a loss counted, where the test
/// expects neither. A test of a limit asks for the real ones.
fn time_limit(product: std::time::Duration) -> std::time::Duration {
    #[cfg(test)]
    if !real_time_limits::are_on() {
        return std::time::Duration::from_secs(600);
    }
    product
}

/// For a test of [`time_limit`]: its own thread then has the product's limits.
#[cfg(test)]
mod real_time_limits {
    thread_local! {
        static ON: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }

    pub(super) fn are_on() -> bool {
        ON.get()
    }

    pub(super) fn ask() {
        ON.set(true);
    }
}

/// Runs `work` on a named helper thread, waiting at most `bound` for
/// it: `Some` when it finishes in time, `None` on timeout (the helper
/// handle is dropped, which detaches the thread, so it finishes on
/// its own holding only its own fds — and the caller never blocks
/// past the bound), on spawn failure, or on panic. The arming mark
/// pass uses this so a hung mount cannot wedge the start; the end
/// join applies the same bound through the drain's done channel below.
fn run_with_bound<T: Send + 'static>(
    name: &str,
    bound: std::time::Duration,
    work: impl FnOnce() -> T + Send + 'static,
) -> Option<T> {
    let (tx, rx) = std::sync::mpsc::channel();
    let helper = crate::threads::builder()
        .name(name.to_string())
        .spawn(move || {
            let _ = tx.send(work());
        });
    let helper = match helper {
        Ok(helper) => helper,
        Err(_) => return None,
    };
    match rx.recv_timeout(bound) {
        Ok(value) => {
            let _ = helper.join();
            Some(value)
        }
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
            let _ = helper.join();
            None
        }
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
            // Dropping the handle detaches the helper; forgetting it
            // would leave the thread joinable (leaked) instead.
            drop(helper);
            None
        }
    }
}

/// How many open bytes prove (or refuse) ELF identity before the bounded
/// export parse runs.
const ELF_MAGIC_LEN: usize = 64;

/// `fanotify_event_metadata` is 24 bytes; libc exposes the struct but no
/// length constant, so the parser uses its size directly.
const FANOTIFY_META_LEN: usize = std::mem::size_of::<libc::fanotify_event_metadata>();
/// `FANOTIFY_METADATA_VERSION` (libc exposes no constant): every record
/// the parser accepts carries it.
const FANOTIFY_METADATA_VERSION: u8 = 3;

/// Finite reason when the loading program's exe link could not be read
/// (it usually already exited).
pub(crate) const LOADER_EXE_UNREADABLE_REASON: &str = "loader exe link unreadable";

/// Operator off switch for file learning: exactly
/// `P11SCOPE_DISABLE_FILE_LEARNING=1` disables the fanotify drain (the
/// capture keeps ordinary discovery and files the disabled-learning
/// gap). Capture-visible in `evidence.p11scope_env`.
pub(crate) const DISABLE_FILE_LEARNING_ENV: &str = "P11SCOPE_DISABLE_FILE_LEARNING";

/// Whether an off-switch value disables learning: exactly `"1"`, like
/// the other `P11SCOPE_*` switches. Pure so tests never mutate the
/// process environment.
pub(crate) fn file_learning_disabled(value: Option<&str>) -> bool {
    value == Some("1")
}

/// The off switch as set in this process's environment.
pub(crate) fn file_learning_disabled_from_env() -> bool {
    file_learning_disabled(
        crate::env_switches::var(DISABLE_FILE_LEARNING_ENV)
            .ok()
            .as_deref(),
    )
}

/// Whether two mount-namespace link texts prove different namespaces:
/// both must have read and differ. An unreadable link proves nothing
/// (an unprivileged observer cannot read `/proc/1/ns/mnt`), so it
/// never files a false scope gap.
pub(crate) fn mount_namespaces_differ(self_ns: Option<&str>, init_ns: Option<&str>) -> bool {
    matches!((self_ns, init_ns), (Some(a), Some(b)) if a != b)
}

/// Whether the observer's mount namespace differs from pid 1's (for
/// example a `--pid=host` container, or the host watching rootless
/// podman): filesystem marks are placed from `/proc/self/mountinfo`
/// only, so filesystems outside this namespace are never marked and
/// their providers are never learned. The caller files the named
/// mount-namespace learning gap; learning still runs in-namespace.
pub(crate) fn observer_mount_namespace_differs_from_init() -> bool {
    let read = |path: &str| {
        std::fs::read_link(path)
            .ok()
            .map(|target| target.to_string_lossy().into_owned())
    };
    mount_namespaces_differ(
        read("/proc/self/ns/mnt").as_deref(),
        read("/proc/1/ns/mnt").as_deref(),
    )
}

/// The declared string table's facts, computed by one bounded pass
/// that consumes the bytes. Its own module, so nothing outside it can
/// reach the span: the symbol walk is linear by construction.
mod name_span {
    use p11scope_file_functions::STANDARD_GETTER_NAMES;

    /// What the pre-filter knows about the declared string table.
    pub(super) struct NameSpan {
        entry_name: bool,
        last_nul: Option<usize>,
    }

    #[cfg(test)]
    thread_local! {
        /// Span elements the construction's iterators yielded on this
        /// thread (test-only, independent of the meter).
        pub(super) static SCANNED: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    }

    /// One inspected span element (a 5-byte window forward, a byte
    /// backward): counted in tests, nothing in a build.
    #[inline(always)]
    fn tick<T>(_: &T) {
        #[cfg(test)]
        SCANNED.with(|scanned| scanned.set(scanned.get() + 1));
    }

    impl NameSpan {
        /// Spends one step, then scans `names` forward once for an
        /// entry name and backward once for its last NUL. `None` when
        /// the step is refused (doubt).
        pub(super) fn scan(names: Vec<u8>, meter: &mut scopekit_elf::ProofMeter) -> Option<Self> {
            if !meter.spend_steps(1) {
                return None;
            }
            let entry_name = entry_scan(&names);
            let last_nul = names.iter().inspect(tick).rposition(|byte| *byte == 0);
            Some(Self {
                entry_name,
                last_nul,
            })
        }

        pub(super) fn holds_entry_name(&self) -> bool {
            self.entry_name
        }

        /// Whether a name starting at `offset` is NUL-terminated inside
        /// the span: a NUL sits in `[offset, len)` iff `offset <= last_nul`.
        pub(super) fn terminates(&self, offset: usize) -> bool {
            self.last_nul.is_some_and(|last| offset <= last)
        }
    }

    /// Suffix-shared string tables store `C_GetFunctionList` inside a
    /// longer token (`PrefixC_GetFunctionList`): search at any offset,
    /// which also finds the getters with another prefix (`NSC_`, `FC_`),
    /// requiring only the trailing delimiter (NUL or the version `@`).
    /// A longer name that merely contains an entry name mid-word still
    /// passes this pre-test and is refused by the full parse; the
    /// pre-test must never refuse a real provider. One pass over the
    /// shared `C_Get` prefix: the drain runs this on every distinct
    /// ELF a busy system opens, so per-name rescans are too slow.
    fn entry_scan(names: &[u8]) -> bool {
        let mut start = 0;
        while start + 5 <= names.len() {
            let Some(relative) = names[start..]
                .windows(5)
                .inspect(tick)
                .position(|window| window == b"C_Get")
            else {
                break;
            };
            let at = start + relative;
            for entry in STANDARD_GETTER_NAMES.map(str::as_bytes) {
                if names[at..].starts_with(entry)
                    && matches!(names.get(at + entry.len()), None | Some(0) | Some(b'@'))
                {
                    return true;
                }
            }
            start = at + 1;
        }
        false
    }
}

#[cfg(test)]
mod tests;
