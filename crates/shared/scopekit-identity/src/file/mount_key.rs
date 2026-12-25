//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//!
//! The row key of an opened file from the mount table: the device of the
//! mount it was opened through, with the inode number of `fstat`.

use scopekit_procfs::maps::ObjectKey;

/// The row key of an opened file as its mount gives it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct MappingFileKey {
    /// The fd's mount identity from `/proc/self/fdinfo`. Zero for lexical
    /// map-derived values that have no opened fd and are therefore not
    /// comparable, and for a proven opened fd whose mount row is
    /// unresolvable (an honestly unknown id); never compare mount ids
    /// across that boundary.
    pub mount_id: u64,
    /// The device of the mount's superblock, as the mount table prints it.
    pub device_major: u64,
    /// Its minor number.
    pub device_minor: u64,
    /// The inode number `fstat` shows.
    pub inode: u64,
}

impl MappingFileKey {
    /// The key without the mount: what a maps row shows for the file.
    pub const fn row_key(self) -> ObjectKey {
        ObjectKey::from_row(self.device_major, self.device_minor, self.inode)
    }
}

/// Returns the device/inode tuple rendered for this fd's mappings in
/// `/proc/*/maps`. On filesystems such as btrfs, `st_dev` can be an anonymous
/// subvolume device while maps reports the containing mount's device.
pub fn mapping_file_key(file: &std::fs::File) -> Result<MappingFileKey, String> {
    let mountinfo = std::fs::read_to_string("/proc/self/mountinfo")
        .map_err(|error| format!("reading mount table failed: {error}"))?;
    mapping_file_key_in_mountinfo(file, &mountinfo)
}

/// The mount ID an opened fd was opened through, from its fdinfo
/// (`mnt_id:`): the key every mount-table resolution matches exactly.
/// Split out so metered callers scan in strides without duplicating
/// the lookup; the error strings stay this function's, shared by all
/// resolutions.
pub fn fd_mount_id(file: &std::fs::File) -> Result<String, String> {
    use std::os::unix::io::AsRawFd as _;

    let fdinfo = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", file.as_raw_fd()))
        .map_err(|error| format!("reading fd mount identity failed: {error}"))?;
    scopekit_procfs::fdinfo::fdinfo_mnt_id_text(&fdinfo)
        .map(str::to_string)
        .map_err(|_| "fd mount identity is missing".to_string())
}

/// Resolves an opened fd's mount ID in the mount table of the process view
/// through which it was opened. Mount IDs name mounts, not global devices, so a
/// foreign `/proc/<pid>/root` fd must not be resolved through the observer's table.
pub fn mapping_file_key_in_mountinfo(
    file: &std::fs::File,
    mountinfo: &str,
) -> Result<MappingFileKey, String> {
    use std::os::unix::fs::MetadataExt as _;

    let metadata = file
        .metadata()
        .map_err(|error| format!("metadata failed: {error}"))?;
    let mount_id = fd_mount_id(file)?;
    let parsed_mount_id = mount_id
        .parse()
        .map_err(|_| format!("invalid fd mount identity {mount_id:?}"))?;
    let device = mountinfo
        .lines()
        .find_map(|line| {
            let mut fields = line.split_ascii_whitespace();
            (fields.next()? == mount_id)
                .then(|| fields.nth(1))
                .flatten()
        })
        .ok_or_else(|| format!("fd mount {mount_id} is missing from the mount table"))?;
    let (major, minor) = device
        .split_once(':')
        .ok_or_else(|| format!("invalid mount device {device:?}"))?;
    Ok(MappingFileKey {
        mount_id: parsed_mount_id,
        device_major: major
            .parse()
            .map_err(|_| format!("invalid mount device {device:?}"))?,
        device_minor: minor
            .parse()
            .map_err(|_| format!("invalid mount device {device:?}"))?,
        inode: metadata.ino(),
    })
}

/// True when `error` is the missing-mount-id failure from
/// [`mapping_file_key_in_mountinfo`] — the only resolution failure a
/// mount-table re-read can heal (mount churn races the first read). Matches
/// the wrapped form too (`mapping identity unavailable: ...`); no other
/// constructor emits the substring.
pub fn is_missing_mount_id_error(error: &str) -> bool {
    error.contains("is missing from the mount table")
}
