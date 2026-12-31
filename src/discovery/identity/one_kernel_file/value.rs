//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! The identity of a file as others hold it.

use super::*;

/// What the identity compares of the kept sight: the mount-resolved device
/// and inode, plus the stat device that tells same-numbered files on
/// different mounts apart. No mount id (the kept mount varies across sets),
/// no size or ctime (a touched file keeps its identity).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct KnownFile {
    device_major: u64,
    device_minor: u64,
    inode: u64,
    fd_dev: u64,
}

/// What a file was first seen as: the device and inode of its mapping and the
/// device that `stat` gave. All names of the file have this one identity, and it
/// never changes. Views that are joined at once, with none known before, have the
/// least of them, so sets that saw them in different orders agree.
///
/// It does not name one file alone. Compare it together with the digest: where
/// an overlay repeats the inode numbers, a written copy has the identity of its
/// original, as has a file that got the number of a deleted one. Two files with
/// the same numbers and the same bytes are one module, with the hooks of both.
/// Size and change time are not in it: a touched file is the same file.
///
/// Only this module makes one. The numbers that reports show are those that a
/// program has for the file in its maps: before kernel 6.8 the mount of an
/// overlay has other ones. They stay as they were at the first sight, too, and
/// decide nothing.
///
/// Code outside this module can compare two of them:
///
/// ```
/// use p11scope::discovery::identity::KernelFileIdentity;
/// fn is_one_file(one: &KernelFileIdentity, other: &KernelFileIdentity) -> bool {
///     let KernelFileIdentity { .. } = one;
///     one == other
/// }
/// ```
///
/// It cannot look inside, nor make one:
///
/// ```compile_fail,E0451
/// use p11scope::discovery::identity::KernelFileIdentity;
/// fn is_one_file(one: &KernelFileIdentity, other: &KernelFileIdentity) -> bool {
///     let KernelFileIdentity { known: _, .. } = one;
///     one == other
/// }
/// ```
///
/// ```compile_fail,E0624
/// use p11scope::discovery::identity::KernelFileIdentity;
/// let make = KernelFileIdentity::of;
/// ```
#[derive(Debug, Clone, Copy)]
pub struct KernelFileIdentity {
    known: KnownFile,
    /// As maps show the file.
    shown: ObjectKey,
}

impl PartialEq for KernelFileIdentity {
    fn eq(&self, other: &Self) -> bool {
        self.known == other.known
    }
}

impl Eq for KernelFileIdentity {}

impl PartialOrd for KernelFileIdentity {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for KernelFileIdentity {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.known.cmp(&other.known)
    }
}

impl std::hash::Hash for KernelFileIdentity {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.known.hash(state);
    }
}

impl KernelFileIdentity {
    pub(super) fn of(first: FirstSight) -> Self {
        Self {
            known: KnownFile {
                device_major: first.mapping.device_major,
                device_minor: first.mapping.device_minor,
                inode: first.mapping.inode,
                fd_dev: first.fd_dev,
            },
            shown: first.shown,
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
            shown: ObjectKey::from_row(device_major, device_minor, ino),
        }
    }
}

impl std::fmt::Display for KernelFileIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let ObjectKey { device, inode } = self.shown;
        write!(f, "dev {}:{} inode {inode}", device.major, device.minor)
    }
}

impl KernelFileIdentity {
    /// The brief rendering for disambiguation suffixes: `dev M:m ino I`.
    /// Showing only, like [`Self`]'s display.
    pub(crate) fn short(&self) -> String {
        let ObjectKey { device, inode } = self.shown;
        format!("dev {}:{} ino {inode}", device.major, device.minor)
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
        let ObjectKey { device, inode } = self.shown;
        serde_json::json!({
            "device": {"major": device.major, "minor": device.minor},
            "inode": inode,
        })
    }

    /// The flat `{"device_major", "device_minor", "inode"}` output
    /// fragment, for event rows. Same showing-only rule as
    /// [`Self::json_device_inode`].
    pub(crate) fn json_flat_numbers(&self) -> serde_json::Value {
        let ObjectKey { device, inode } = self.shown;
        serde_json::json!({
            "device_major": device.major,
            "device_minor": device.minor,
            "inode": inode,
        })
    }
}
