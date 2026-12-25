//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The opened file that a hook is set through.

use super::*;

/// Chosen once, so that the path that is hooked, the file that is kept and the
/// check afterwards are about one opened file. An object can have more than one:
/// see `one_kernel_file`.
#[derive(Debug, Clone)]
pub(crate) struct HookFile {
    file: TableHandle,
    proof: FileProof,
    digest: String,
    readable_again: bool,
}

impl HookFile {
    pub(super) fn of(entry: &Entry) -> Self {
        let name = entry.standing();
        Self {
            readable_again: name.readable_again(),
            file: name.file,
            proof: name.proof,
            digest: entry.sha256.clone(),
        }
    }

    pub(crate) fn path(&self) -> PathBuf {
        PathBuf::from(format!("/proc/self/fd/{}", self.file.as_raw_fd()))
    }

    pub(crate) fn file(&self) -> &Arc<std::fs::File> {
        self.file.arc()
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
