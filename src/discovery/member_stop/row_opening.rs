//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/member_stop.rs

use super::*;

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

/// Each mount of a `mountinfo` listing: its filesystem type and its
/// device (kernel encoding). Parsed as bytes: a mount point is printed
/// raw apart from four escaped characters, so it need not be UTF-8.
/// Unparsable lines are skipped.
pub(super) fn mount_types(mountinfo: &[u8]) -> impl Iterator<Item = (&[u8], u64)> {
    mountinfo.split(|byte| *byte == b'\n').filter_map(|line| {
        let separator = line.windows(3).position(|window| window == b" - ")?;
        let (mount, source) = (&line[..separator], &line[separator + 3..]);
        let fstype = source
            .split(|byte| *byte == b' ')
            .next()
            .unwrap_or_default();
        let device = mount.split(|byte| *byte == b' ').nth(2)?;
        let device = std::str::from_utf8(device).ok()?;
        let (major, minor) = device.split_once(':')?;
        Some((
            fstype,
            kernel_dev(major.parse::<u64>().ok()?, minor.parse::<u64>().ok()?),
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
    // SAFETY: `kill` takes a process number and a signal only.
    if unsafe { libc::kill(pid, libc::SIGCONT) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Whether a process that started at `start_ticks` (`/proc` starttime,
/// on the boot clock) already existed at the kernel stop stamped
/// `stop_ns` (on the monotonic clock): its age on the boot clock is at
/// least the stop's age on the monotonic clock. Ages need no conversion
/// between the two clocks; a suspend only makes the process look older.
/// The start is floored to a clock tick, so a number reused within one
/// tick of the stop is not told apart. A zero stamp or an unreadable
/// clock proves nothing: `None`, which callers treat as doubt (and
/// doubt resumes).
pub(super) fn born_before_stop(start_ticks: u64, stop_ns: u64) -> Option<bool> {
    if stop_ns == 0 {
        return None;
    }
    let monotonic = crate::attach::monotonic_ns()?;
    let boot = crate::discovery::pause::boot_ns()?;
    let started = start_ticks.saturating_mul(crate::discovery::pause::clock_tick_ns());
    Some(boot.saturating_sub(started) >= monotonic.saturating_sub(stop_ns))
}

/// When a row's bound starts: the kernel's stamp (never later than this
/// pass), else the first pass that saw the row.
pub(super) fn stop_since(stop: &MemberStop, first_seen: Option<u64>, now_ns: u64) -> u64 {
    match stop.hook_ts_ns {
        0 => first_seen.unwrap_or(now_ns),
        stamp => stamp.min(now_ns),
    }
}

/// Kernel `dev_t` encoding (`MKDEV`: major in the high 12 bits of 32).
pub(super) fn kernel_dev(major: u64, minor: u64) -> u64 {
    (major << 20) | minor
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
        rows.push(ExecRow {
            start,
            end,
            key: MemberFileKey {
                dev: kernel_dev(major, minor),
                ino,
            },
            maps_ino: ino,
            maps_dev: kernel_dev(major, minor),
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

/// Accepts an opened file only when its inode number is the one the
/// maps snapshot printed. Another thread of the stopped member may remap
/// the range between the snapshot and the open, and a path may name a
/// newer file. Through `map_files` the kernel row's own inode number is
/// accepted too: on overlayfs that link opens the backing file, which
/// the hook keyed. The stopping row must open the kernel row's inode
/// itself (the VMA's own file is the stopped one); by path, also the
/// inode maps printed.
/// Inode numbers only: the device encodings differ between `stat` and
/// the kernel's superblock (btrfs subvolumes).
pub(super) fn opened_row_file(
    file: std::fs::File,
    row: &ExecRow,
    through_map_files: bool,
) -> Result<(std::fs::File, std::fs::Metadata), String> {
    let meta = file
        .metadata()
        .map_err(|error| format!("member file metadata: {error}"))?;
    let ino = meta.ino();
    let accepted = if row.stopping {
        // By path, the file maps printed: the stopped one only when
        // that is the kernel row's inode too.
        ino == row.key.ino && (through_map_files || ino == row.maps_ino)
    } else {
        ino == row.maps_ino || (through_map_files && ino == row.key.ino)
    };
    if accepted {
        Ok((file, meta))
    } else {
        Err("the opened member file is no longer the mapped inode".into())
    }
}
