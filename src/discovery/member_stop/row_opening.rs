//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/member_stop.rs

use super::*;
use crate::discovery::identity::kernel_key::KernelFile;
use scopekit_identity::KernelDev;
use scopekit_procfs::maps::{Device, ObjectKey};

/// One executable file row of a member's maps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ExecRow {
    pub(super) start: u64,
    pub(super) end: u64,
    /// The identity cleared for this row: the `maps` one, or the kernel
    /// row's own for the stopping mapping.
    pub(super) key: MemberFileKey,
    /// The inode number `maps` printed: what an opened file must match.
    pub(super) maps_ino: u64,
    /// The device `maps` printed, in the kernel encoding.
    pub(super) maps_dev: u64,
    /// The row the kernel stop names (its exact mapping).
    pub(super) stopping: bool,
    pub(super) path: Vec<u8>,
}

pub(super) const NOT_THE_MAPPED_FILE: &str = "the opened member file is no longer the mapped inode";

/// The opened file of a row, with the kernel's own file behind it where that had
/// to be asked to accept it.
pub(super) struct RowFile {
    pub(super) file: std::fs::File,
    pub(super) meta: std::fs::Metadata,
    pub(super) kernel: Option<KernelFile>,
    /// Opened in the layer below the overlay that the row is on.
    pub(super) is_below: bool,
}

impl RowFile {
    pub(super) fn opened_as(&self) -> OpenedAs {
        OpenedAs {
            stamp: Stamp::of(&self.meta),
            kernel: self.kernel,
        }
    }
}

/// Each mount of a `mountinfo` listing: its filesystem type and its
/// device (kernel encoding). Unparsable lines are skipped.
pub(super) fn mount_types(mountinfo: &[u8]) -> impl Iterator<Item = (&[u8], u64)> {
    scopekit_procfs::mountinfo::rows(mountinfo).filter_map(|row| {
        let device = std::str::from_utf8(row.device).ok()?;
        let (major, minor) = device.split_once(':')?;
        Some((
            row.fstype,
            KernelDev::of_pair(Device {
                major: major.parse::<u64>().ok()?,
                minor: minor.parse::<u64>().ok()?,
            })
            .word(),
        ))
    })
}

/// The devices (kernel encoding) of FUSE-backed mounts (`fuse`,
/// `fuse.*`, `fuseblk`, `fuseblk.*`) in a `mountinfo` listing.
pub(super) fn fuse_devices(mountinfo: &[u8]) -> BTreeSet<u64> {
    mount_types(mountinfo)
        .filter(|(fstype, _)| {
            *fstype == b"fuse"
                || *fstype == b"fuseblk"
                || fstype.starts_with(b"fuse.")
                || fstype.starts_with(b"fuseblk.")
        })
        .map(|(_, device)| device)
        .collect()
}

/// The devices (kernel encoding) of overlay mounts in a `mountinfo`
/// listing.
pub(super) fn overlay_devices(mountinfo: &[u8]) -> BTreeSet<u64> {
    mount_types(mountinfo)
        .filter(|(fstype, _)| *fstype == b"overlay")
        .map(|(_, device)| device)
        .collect()
}

/// Sends `SIGCONT` to a process number (no pidfd could be opened).
pub(super) fn signal_by_number(tgid: u32) -> std::io::Result<()> {
    let pid = i32::try_from(tgid).map_err(|_| std::io::Error::from_raw_os_error(libc::ESRCH))?;
    if crate::process::child::kill(pid, libc::SIGCONT) != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// When a row's bound starts: the kernel's stamp (never later than this
/// pass), else the first pass that saw the row.
pub(super) fn stop_since(stop: &MemberStop, first_seen: Option<u64>, now_ns: u64) -> u64 {
    match stop.hook_ts_ns {
        0 => first_seen.unwrap_or(now_ns),
        stamp => stamp.min(now_ns),
    }
}

/// Executable file rows of one maps snapshot: `x` permission, a nonzero
/// inode, a path. Malformed rows are skipped (the kernel never emits
/// them; a skip only means no clearance for that row).
pub(super) fn exec_rows(maps: &[u8]) -> Vec<ExecRow> {
    let mut rows = Vec::new();
    for line in maps.split(|byte| *byte == b'\n') {
        let mut fields = line.splitn(6, |byte| *byte == b' ');
        let (Some(range), Some(perms), Some(_offset), Some(dev), Some(inode)) = (
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
        ) else {
            continue;
        };
        let path = fields
            .next()
            .map(|rest| rest.trim_ascii_start())
            .unwrap_or_default();
        if perms.get(2) != Some(&b'x') || !path.starts_with(b"/") {
            continue;
        }
        let parse_hex = |text: &[u8]| {
            std::str::from_utf8(text)
                .ok()
                .and_then(|text| u64::from_str_radix(text, 16).ok())
        };
        let Some((start, end)) = std::str::from_utf8(range)
            .ok()
            .and_then(|range| range.split_once('-'))
            .and_then(|(start, end)| {
                Some((
                    u64::from_str_radix(start, 16).ok()?,
                    u64::from_str_radix(end, 16).ok()?,
                ))
            })
        else {
            continue;
        };
        let Some(colon) = dev.iter().position(|byte| *byte == b':') else {
            continue;
        };
        let (Some(major), Some(minor)) = (parse_hex(&dev[..colon]), parse_hex(&dev[colon + 1..]))
        else {
            continue;
        };
        let Some(ino) = std::str::from_utf8(inode)
            .ok()
            .and_then(|inode| inode.parse::<u64>().ok())
            .filter(|ino| *ino != 0)
        else {
            continue;
        };
        let dev = KernelDev::of_pair(Device { major, minor }).word();
        rows.push(ExecRow {
            start,
            end,
            key: MemberFileKey { dev, ino },
            maps_ino: ino,
            maps_dev: dev,
            stopping: false,
            path: path.to_vec(),
        });
    }
    rows
}

/// Puts the stopping file first under its kernel key. `maps` prints the
/// user-visible inode, while the hook reads the VMA's own file: for an
/// overlayfs (backing-file) mapping the device, and possibly the inode
/// number, differ from the row's. Only a row on an overlay mount (from
/// the member's `mountinfo`) may differ in both. The kernel row names its mapping's
/// exact range, so the `maps` row holding that range's start is the
/// stopping file whatever it prints; it is proven again under the kernel
/// key, so clearing that key is what stops later mappers from stopping on
/// the same file. Neighbor rows keep their `maps` keys (correct whenever
/// the two agree; a mismatched one costs one more stop for the first
/// mapper of that file, which then clears it under its own kernel key).
/// No row holds the range when it was unmapped since: nothing is added,
/// and the file stays uncleared. Only the exact mapping counts (the same
/// start and end), and in the kernel's own device domain the same inode
/// too: another thread of the member may replace the range before the
/// group stop completes, and the replacement proves nothing about the
/// stopped file, which then stays unproven (the named gap).
pub(super) fn with_stopping_row(
    mut rows: Vec<ExecRow>,
    stop: &MemberStop,
    overlay: &BTreeSet<u64>,
) -> Vec<ExecRow> {
    let Some(at) = rows.iter().position(|row| {
        row.start == stop.vm_start
            && row.end == stop.vm_end
            && if row.maps_dev == stop.file.dev {
                row.maps_ino == stop.file.ino
            } else {
                overlay.contains(&row.maps_dev)
            }
    }) else {
        return rows;
    };
    if rows[at].key == stop.file {
        let mut row = rows.remove(at);
        row.stopping = true;
        rows.insert(0, row);
    } else {
        let row = ExecRow {
            key: stop.file,
            stopping: true,
            ..rows[at].clone()
        };
        rows.insert(0, row);
    }
    rows
}

/// The kernel's key of an opened file, or none when the member's time is over:
/// a question to the kernel must not keep it stopped any longer.
pub(super) fn kernel_file_within(
    file: &std::fs::File,
    deadline: std::time::Instant,
) -> Option<KernelFile> {
    if crate::clock::now() >= deadline {
        return None;
    }
    ask(file)
}

/// Opens the file a maps row names. The `map_files` link follows the
/// VMA's own file and needs `CAP_CHECKPOINT_RESTORE` or `CAP_SYS_ADMIN`;
/// without either (or when that open fails) the row's path is opened
/// through the member's root. Either way the opened file must
/// still be the row's (see [`opened_row_file`]). A refusal only means the
/// row is not proven this pass.
pub(super) fn open_exec_row(
    proc: &crate::process::ProcPin<'_>,
    pid: u32,
    row: &ExecRow,
    deadline: std::time::Instant,
) -> Result<RowFile, String> {
    #[cfg(test)]
    if let Some(injected) = super::super::tests::member_stop_charge::injected_open(row.key) {
        return injected.map(|(file, meta)| RowFile {
            file,
            meta,
            kernel: None,
            is_below: false,
        });
    }
    let ask = &mut |file: &std::fs::File| kernel_file_within(file, deadline);
    let opened = if let Ok(file) = proc.open_mapped_file(row.start, row.end, deadline) {
        opened_row_file(file, row, true, ask)
    } else {
        open_by_path(pid, row, ask)
    };
    if opened.is_err() && row.stopping {
        // A container changed the file since: every way to it leads to the copy.
        return file_below(proc, &row.path, row.key, deadline).ok_or(NOT_THE_MAPPED_FILE.into());
    }
    opened
}

fn open_by_path(
    pid: u32,
    row: &ExecRow,
    ask: &mut dyn FnMut(&std::fs::File) -> Option<KernelFile>,
) -> Result<RowFile, String> {
    use std::os::unix::ffi::OsStrExt as _;
    let path = scopekit_procfs::maps::deleted_name(&row.path).unwrap_or(&row.path);
    let mut rooted = std::ffi::OsString::from(format!("/proc/{pid}/root"));
    rooted.push(std::ffi::OsStr::from_bytes(path));
    let file =
        std::fs::File::open(&rooted).map_err(|error| format!("opening member file: {error}"))?;
    opened_row_file(file, row, false, ask)
}

/// The file with this kernel's `key` in a layer below the overlay that `path` of
/// the program is on. A container that changes a file works on a copy; the file
/// from before stays there, and the programs that loaded it go on with it. The
/// key proves it: a path of a layer can lead to anything here.
pub(super) fn file_below(
    proc: &crate::process::ProcPin<'_>,
    path: &[u8],
    key: MemberFileKey,
    deadline: std::time::Instant,
) -> Option<RowFile> {
    let path = std::str::from_utf8(scopekit_procfs::maps::deleted_name(path).unwrap_or(path));
    let path = crate::discovery::identity::normalize_target_path(path.ok()?)?;
    let layers = paths_below(proc, std::path::Path::new(&path), deadline)?;
    layers.into_iter().find_map(|layer| {
        let file = scopekit_heldfile::open::open_object(&layer).ok()?;
        let kernel = kernel_file_within(&file, deadline).filter(|file| file.key() == key)?;
        let meta = file.metadata().ok()?;
        Some(RowFile {
            file,
            meta,
            kernel: Some(kernel),
            is_below: true,
        })
    })
}

/// The mount table names the layers by the paths of who mounted them, so they
/// are opened from here and not through the root of the program.
fn paths_below(
    proc: &crate::process::ProcPin<'_>,
    path: &std::path::Path,
    deadline: std::time::Instant,
) -> Option<Vec<std::path::PathBuf>> {
    #[cfg(test)]
    if let Some(layer) = tests::layer_below() {
        return Some(vec![layer]);
    }
    let mounts = proc.read_mountinfo(deadline, MEMBER_STOP_MAPS_BYTES).ok()?;
    let mounts = String::from_utf8_lossy(&mounts);
    Some(scopekit_procfs::mountinfo::lower_candidates_from_mountinfo(
        &mounts, path,
    ))
}

/// Accepts an opened file only when its inode number is the one the
/// maps snapshot printed. Another thread of the stopped member may remap
/// the range between the snapshot and the open, and a path may name a
/// newer file. Through `map_files` the kernel row's own inode number is
/// accepted too: on overlayfs that link opens the backing file, which
/// the hook keyed. The stopping row must open the kernel row's inode
/// itself (the VMA's own file is the stopped one); by path, also the
/// inode maps printed.
/// On an overlay the numbers do not settle the stopping row. A file that was
/// changed in a container keeps showing the number of the file it was copied
/// from, while the hook read the one of the copy. So `ask` gets the kernel's own
/// key of the opened file, and only the key of the stop will do.
/// Through `map_files` the VMA's own file was opened, so inode numbers
/// are enough. A path can lead to a file of another file system with the
/// same number: there the row must mean the opened file, device and all.
pub(super) fn opened_row_file(
    file: std::fs::File,
    row: &ExecRow,
    through_map_files: bool,
    ask: &mut dyn FnMut(&std::fs::File) -> Option<KernelFile>,
) -> Result<RowFile, String> {
    let mut kernel = None;
    let meta = file
        .metadata()
        .map_err(|error| format!("member file metadata: {error}"))?;
    let ino = meta.ino();
    let accepted = if row.stopping {
        // By path, the file maps printed: the stopped one only when
        // that is the kernel row's inode too.
        let by_numbers = ino == row.key.ino
            && (through_map_files || ino == row.maps_ino && is_the_rows(&file, row));
        by_numbers && !scopekit_identity::file::probe::fd_is_on_overlayfs(&file) || {
            kernel = ask(&file);
            kernel.is_some_and(|file| file.key() == row.key)
        }
    } else if through_map_files {
        // Before Linux 6.8 maps prints the numbers of the file below an overlay.
        ino == row.maps_ino || ino == row.key.ino || is_the_rows(&file, row)
    } else {
        ino == row.maps_ino && is_the_rows(&file, row)
    };
    if accepted {
        Ok(RowFile {
            file,
            meta,
            kernel,
            is_below: false,
        })
    } else {
        Err(NOT_THE_MAPPED_FILE.into())
    }
}

/// Whether the maps row's device and inode mean this file (see
/// [`scopekit_identity::file::rows::row_means`]). Where rows show
/// other numbers than `fstat`, one page is mapped to see them. That has its own
/// bounds and draws nothing on the capture's budget: a spent budget must not
/// refuse the file that was stopped.
fn is_the_rows(file: &std::fs::File, row: &ExecRow) -> bool {
    let row = ObjectKey {
        device: KernelDev::from_word(row.maps_dev).decode(),
        inode: row.maps_ino,
    };
    scopekit_identity::file::rows::row_hint(file).is_ok_and(|hint| {
        scopekit_identity::file::rows::row_means(
            row,
            hint,
            file,
            &mut scopekit_heldfile::UnboundedProbeBudget,
            &scopekit_identity::file::probe::KernelSelfMappingProbe,
        )
    })
}
