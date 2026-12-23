//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach/image_query.rs

use super::*;
use scopekit_procfs::maps_read::{read_settled_maps, settled_or_refused};

pub(super) fn parse_absence_maps(
    bytes: &[u8],
    max_rows: usize,
) -> Result<Vec<scopekit_procfs::maps::MapEntry>, ImageQueryRefusal> {
    if !bytes.is_empty() && bytes.last() != Some(&b'\n') {
        return Err(ImageQueryRefusal::Stream);
    }
    // A COMPLETE over-limit enumeration refuses BEFORE parser allocations;
    // it is never truncated into a provider-free statement.
    if bytes.len() > ABSENCE_MAPS_BYTES
        || bytes
            .split(|byte| *byte == b'\n')
            .filter(|line| !line.is_empty())
            .count()
            > max_rows
    {
        return Err(ImageQueryRefusal::Capacity);
    }
    scopekit_procfs::maps::parse_maps(bytes).map_err(|_| ImageQueryRefusal::Stream)
}

/// The complete retained maps read plus full parse, shared by the
/// positive scan and the absence enumeration. No identity decision:
/// both seals select/confirm from these entries through the same
/// `ranges_for`/`confirm_identity` functions.
pub(super) fn read_parsed_maps_with(
    proc: &crate::process::ProcPin<'_>,
    deadline: Instant,
    max_bytes: usize,
    after_maps: impl FnOnce(),
) -> Result<Vec<scopekit_procfs::maps::MapEntry>, ImageQueryRefusal> {
    let entries = read_settled_maps(|| {
        let bytes = proc
            .read_maps(deadline, max_bytes)
            .map_err(|_| ImageQueryRefusal::Custody)?;
        if !bytes.is_empty() && bytes.last() != Some(&b'\n') {
            return Err(ImageQueryRefusal::Stream);
        }
        scopekit_procfs::maps::parse_maps(&bytes).map_err(|_| ImageQueryRefusal::Stream)
    })?;
    let entries = settled_or_refused(entries).map_err(|_| ImageQueryRefusal::Stream)?;
    // A live process always maps something, so a listing that parses
    // to no entries — the 0-byte read or a blank listing — is a
    // corrupt read, never a witness: refuse exactly like the absence
    // path's empty-listing refusal.
    if entries.is_empty() {
        return Err(ImageQueryRefusal::Stream);
    }
    after_maps();
    Ok(entries)
}

/// Actual retained maps/read/relative-stat path shared by LiveImageScan and
/// bounded I/O controls. No parser or identity decision is reimplemented.
pub(super) fn read_confirmed_ranges_with(
    proc: &crate::process::ProcPin<'_>,
    maps_keys: &[scopekit_procfs::maps::ObjectKey],
    identity: crate::discovery::instances::MappedFileIdentity,
    deadline: Instant,
    max_bytes: usize,
    after_maps: impl FnOnce(),
) -> Result<Vec<MapRange>, ImageQueryRefusal> {
    let entries = read_parsed_maps_with(proc, deadline, max_bytes, after_maps)?;
    let mut ranges = Vec::new();
    for key in maps_keys {
        ranges.extend(crate::discovery::instances::ranges_for(
            &entries,
            key.device.major,
            key.device.minor,
            key.inode,
        ));
    }
    if ranges.len() > 16_384 {
        return Err(ImageQueryRefusal::Capacity);
    }
    // Maps selection and map_files stat are different device domains.
    crate::discovery::instances::confirm_identity(ranges, identity, |start, end| {
        proc.mapped_file_identity(start, end, deadline)
    })
    .map_err(|_| ImageQueryRefusal::Custody)
}

pub(super) fn read_fd_access_mode(fd: std::os::fd::RawFd) -> std::io::Result<libc::c_int> {
    // SAFETY: F_GETFL takes no pointer argument; an invalid FD returns EBADF.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(flags & libc::O_ACCMODE)
}

pub(super) fn validate_image_map_contract(
    name: &str,
    actual: super::super::ExactMapMetadata,
    expected: super::super::ExactMapMetadata,
    original_fd: BorrowedFd<'_>,
) -> anyhow::Result<()> {
    use anyhow::{Context as _, ensure};
    super::super::compare_map_metadata(name, actual, expected)?;
    if matches!(name, "IMAGE_CONTINUITY" | "IMAGE_TGID_INDEX") {
        // Linux retains NO_PREALLOC on the map object but moves WRONLY to
        // the created FD. Check the original owned FD, without reopening it.
        let mode = read_fd_access_mode(original_fd.as_raw_fd())
            .with_context(|| format!("reading {name} map FD access mode"))?;
        ensure!(mode == libc::O_WRONLY, "{name} map FD must be write-only");
    }
    Ok(())
}

pub(in crate::attach) fn prepare_maps(ebpf: &aya::Ebpf, full: bool) -> anyhow::Result<()> {
    use anyhow::Context as _;
    let hashes = if full {
        p11scope_ebpf_common::IMAGE_IDENTITY_TICKET_LIMIT as u32
    } else {
        1
    };
    for (name, kind, key, value, count, flags) in [
        (
            "IMAGE_CONTINUITY",
            aya::maps::MapType::Hash,
            8,
            24,
            hashes,
            1,
        ),
        (
            "IMAGE_TGID_INDEX",
            aya::maps::MapType::Hash,
            8,
            8,
            hashes,
            1,
        ),
        (
            "IMAGE_QUERY_REQUESTS",
            aya::maps::MapType::Hash,
            8,
            24,
            if full { QUERY_LIMIT as u32 } else { 1 },
            129,
        ),
        ("IMAGE_QUERY_CTL", aya::maps::MapType::Array, 4, 56, 1, 0),
        ("INSTANCE_GEN", aya::maps::MapType::Array, 4, 8, 4, 1024),
    ] {
        let map =
            crate::bpf_maps::for_table_read(ebpf, name).with_context(|| format!("{name} map"))?;
        let data = super::super::policy_map_data(name, map)?;
        validate_image_map_contract(
            name,
            super::super::read_map_metadata(name, data)?,
            super::super::map_metadata(kind, key, value, count, flags),
            data.fd().as_fd(),
        )?;
        if matches!(name, "IMAGE_CONTINUITY" | "IMAGE_TGID_INDEX") {
            super::super::freeze_map(name, map)?;
        }
    }
    Ok(())
}
