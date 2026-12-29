//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! The opened file that a hook is set through.

use super::file_proof::FileProof;
use super::kernel_key::KernelKey;
use super::one_kernel_file::Names;
use super::retained::Entry;
use crate::discovery::handle_table::TableHandle;
use p11scope_providers::FileAnswer;
use p11scope_providers::guard::{Asks, Hook, hooked_file};
use scopekit_heldfile::hash::RunningDigest;
use std::os::fd::AsRawFd as _;
use std::os::unix::fs::FileExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

/// Chosen once, so that the path that is hooked, the file that is kept and the
/// check afterwards are about one opened file. An object can have more than one:
/// see `one_kernel_file`.
#[derive(Debug, Clone)]
pub(crate) struct HookFile {
    file: TableHandle,
    kernel: KernelKey,
    proof: FileProof,
    digest: String,
    readable_again: bool,
    names: Names,
}

impl HookFile {
    pub(super) fn of(entry: &Entry) -> Self {
        let name = entry.standing();
        Self {
            readable_again: name.readable_again(),
            file: name.file,
            kernel: name.kernel,
            proof: name.proof,
            digest: entry.sha256.clone(),
            names: entry.names.clone(),
        }
    }

    pub(crate) fn path(&self) -> PathBuf {
        PathBuf::from(format!("/proc/self/fd/{}", self.file.as_raw_fd()))
    }

    /// The path for a uprobe-multi link: the same one, but that of the file in its
    /// layer when the kernel could not remove a hook on the overlay safely. The
    /// kernel has the same hook either way. Single hooks do not need it.
    pub(crate) fn path_for_link(&self) -> PathBuf {
        self.kernel.below().path_for_link(&self.file, self.path())
    }

    pub(crate) fn file(&self) -> &Arc<std::fs::File> {
        self.file.arc()
    }

    /// Sets a hook with `attach`, which gets the path. It is closed again if the
    /// file changed meanwhile. A file that changed before gets none: after a
    /// refusal each function is tried alone, and setting and closing a hook for
    /// each took seconds, in which programs stood still.
    pub(crate) fn hook<L: Send + 'static, E: From<std::io::Error>>(
        &self,
        attach: impl FnOnce(&Path) -> Result<L, E>,
    ) -> Result<Hook, E> {
        self.set(|| attach(&self.path()))
    }

    /// The same for a uprobe-multi link, which gets [`Self::path_for_link`].
    pub(crate) fn hook_by_link<L: Send + 'static, E: From<std::io::Error>>(
        &self,
        attach: impl FnOnce(&Path) -> Result<L, E>,
    ) -> Result<Hook, E> {
        self.set(|| attach(&self.path_for_link()))
    }

    fn set<L: Send + 'static, E: From<std::io::Error>>(
        &self,
        attach: impl FnOnce() -> Result<L, E>,
    ) -> Result<Hook, E> {
        self.check()?;
        let (names, proof, held) = (self.names.clone(), self.proof.clone(), self.file().clone());
        let digest = self.digest.clone();
        let asks = Asks {
            has_other_bytes: Box::new(move |file, is_enough| {
                has_other_bytes(file, &digest, is_enough)
            }),
            on_leave: Box::new(move |in_time| {
                // New times mean that somebody may have written before.
                names.hooks_have_left(&proof, in_time && proof.stands(&held))
            }),
        };
        let file = hooked_file(self.file(), asks);
        let hook = file.hook(attach)?;
        self.check()?;
        Ok(hook)
    }

    /// After a hook was set: whether it is on the file that was meant. On an
    /// overlay the same opened file leads to another one after a change. One that
    /// is being read again is the same file; its bytes are judged later.
    pub(crate) fn check(&self) -> std::io::Result<()> {
        let answer = self
            .proof
            .ask(&self.file, &self.digest, self.readable_again)
            .map_err(std::io::Error::other)?;
        match answer {
            FileAnswer::Proven | FileAnswer::Reading => Ok(()),
            FileAnswer::Changed | FileAnswer::Unreadable => {
                Err(std::io::Error::other("the file changed while attaching"))
            }
        }
    }
}

/// Reads the file from its beginning. Bytes that nobody can tell are others, also
/// when it was `is_enough` before the end.
fn has_other_bytes(file: &std::fs::File, digest: &str, is_enough: &dyn Fn() -> bool) -> bool {
    let mut read = RunningDigest::default();
    let mut buffer = vec![0; 256 * 1024];
    let mut at = 0;
    loop {
        if is_enough() {
            return true;
        }
        match file.read_at(&mut buffer, at) {
            Ok(0) => return digest.is_empty() || read.finish() != digest,
            Ok(length) => {
                read.update(&buffer[..length]);
                at += length as u64;
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return true,
        }
    }
}

/// What happened to the hooks of a file when somebody wrote into it.
#[derive(Debug, Default)]
pub(super) struct HooksLeft {
    /// They were taken out for him.
    has_no_hooks: AtomicBool,
    /// Before he wrote: every call that they saw is one of the known bytes.
    all_calls_count: AtomicBool,
}

impl Names {
    /// From now on the file is a changed one by all its names, whatever it
    /// holds, so that it is read again and gets new hooks.
    pub(super) fn hooks_have_left(&self, proof: &FileProof, in_time: bool) {
        self.left()
            .all_calls_count
            .store(in_time, Ordering::Relaxed);
        self.left().has_no_hooks.store(true, Ordering::Relaxed);
        proof.lose();
        for name in self.list().iter() {
            name.proof.lose();
        }
    }

    /// Whether the hooks saw no call of other bytes, and will see none.
    pub(super) fn all_calls_count(&self) -> bool {
        self.left().all_calls_count.load(Ordering::Relaxed)
    }

    pub(super) fn have_no_hooks(&self) -> bool {
        self.left().has_no_hooks.load(Ordering::Relaxed)
    }
}
