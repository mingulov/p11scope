//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! The identity of a file as others hold it.

use super::*;

/// The one identity of one kernel file, fixed from its first sight to the
/// end of the recording: the mount-resolved mapping and stat device the
/// object went by when it was first seen. Every name of the file shares
/// it. A group of views the kernel joins all at once, with none known
/// before, mints the least of them, so two sets that saw the same views
/// in different orders still mint one identity. Only which file the kept
/// sight names says which file it is — never its size or ctime, so a
/// touched file keeps its identity and a changed one is told apart by its
/// digest, not by a new identity. Like device-plus-inode
/// before it, a number used again for another file after a delete reads
/// as the same identity; the digest and the pin-change watch tell the
/// swap apart, exactly as they did for numbers. Only
/// this module mints it, from the kept triple it remembers; the content
/// stays private so no other place can rebuild it from numbers or take it
/// apart. Numbers render for showing only.
///
/// Code outside this module cannot build one from numbers:
///
/// ```compile_fail,E0560
/// use p11scope::discovery::identity::KernelFileIdentity;
/// let _ = KernelFileIdentity { dev_major: 0, dev_minor: 35, ino: 45598 };
/// ```
///
/// ```compile_fail,E0599
/// use p11scope::discovery::identity::KernelFileIdentity;
/// let _ = KernelFileIdentity::from_numbers(0, 35, 45598);
/// ```
/// What the identity keeps of the kept sight: the mount-resolved device
/// and inode it renders, plus the stat device that tells same-numbered
/// files on different mounts apart. No mount id (the kept mount varies
/// across sets), no size or ctime (a touched file keeps its identity).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct KnownFile {
    device_major: u64,
    device_minor: u64,
    inode: u64,
    fd_dev: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KernelFileIdentity {
    known: KnownFile,
}

impl KernelFileIdentity {
    pub(super) fn of(known: (MappingFileKey, u64, Pin)) -> Self {
        Self {
            known: KnownFile {
                device_major: known.0.device_major,
                device_minor: known.0.device_minor,
                inode: known.0.inode,
                fd_dev: known.1,
            },
        }
    }

    /// Test-only identity from numbers: production mints only from the
    /// first-seen triple through [`PinnedObjects::identity`]. Distinct
    /// numbers give distinct identities; equal numbers the same one.
    #[cfg(test)]
    pub(crate) fn scripted(device_major: u64, device_minor: u64, ino: u64) -> Self {
        Self {
            known: KnownFile {
                device_major,
                device_minor,
                inode: ino,
                fd_dev: device_major,
            },
        }
    }
}

impl std::fmt::Display for KernelFileIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let known = self.known;
        write!(
            f,
            "dev {}:{} inode {}",
            known.device_major, known.device_minor, known.inode
        )
    }
}

impl KernelFileIdentity {
    /// The brief rendering for disambiguation suffixes: `dev M:m ino I`.
    /// Showing only, like [`Self`]'s display.
    pub(crate) fn short(&self) -> String {
        let known = self.known;
        format!(
            "dev {}:{} ino {}",
            known.device_major, known.device_minor, known.inode
        )
    }

    /// Whether the file this identity was fixed from carries this inode
    /// number: the operator-exclude tiebreak, answered with a bool so no
    /// numbers leave the identity.
    pub(crate) fn same_pin_ino(&self, ino: u64) -> bool {
        self.known.inode == ino
    }

    /// The `{"device": {"major", "minor"}, "inode"}` output fragment:
    /// reports show the identity's rendering; the numbers never leave it
    /// as values.
    pub(crate) fn json_device_inode(&self) -> serde_json::Value {
        let known = self.known;
        serde_json::json!({
            "device": {"major": known.device_major, "minor": known.device_minor},
            "inode": known.inode,
        })
    }

    /// The flat `{"device_major", "device_minor", "inode"}` output
    /// fragment, for event rows. Same showing-only rule as
    /// [`Self::json_device_inode`].
    pub(crate) fn json_flat_numbers(&self) -> serde_json::Value {
        let known = self.known;
        serde_json::json!({
            "device_major": known.device_major,
            "device_minor": known.device_minor,
            "inode": known.inode,
        })
    }
}
