//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach/load.rs

use super::*;

#[repr(C)]
#[derive(Default)]
pub(in crate::attach) struct BpfMapElementAttr {
    pub(in crate::attach) map_fd: u32,
    pub(in crate::attach) _pad: u32,
    pub(in crate::attach) key: u64,
    pub(in crate::attach) value: u64,
    pub(in crate::attach) flags: u64,
}

pub(in crate::attach) const BPF_MAP_LOOKUP_ELEM: u32 = 1;

pub(in crate::attach) const BPF_MAP_UPDATE_ELEM: u32 = 2;

pub(in crate::attach) const BPF_NOEXIST: u64 = 1;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::attach) enum RootElementOperation {
    Seed,
    Read,
}

pub(in crate::attach) fn root_affiliation_element_with(
    map_fd: BorrowedFd<'_>,
    pidfd: BorrowedFd<'_>,
    operation: RootElementOperation,
    mut syscall: impl FnMut(u32, &BpfMapElementAttr, usize) -> std::io::Result<()>,
) -> Result<()> {
    let key = pidfd.as_raw_fd();
    match operation {
        RootElementOperation::Seed => {
            let value = ROOT_AFFILIATION_POSITIVE;
            let attr = BpfMapElementAttr {
                map_fd: map_fd.as_raw_fd() as u32,
                key: (&key as *const i32) as u64,
                value: (&value as *const u64) as u64,
                flags: BPF_NOEXIST,
                ..BpfMapElementAttr::default()
            };
            syscall(BPF_MAP_UPDATE_ELEM, &attr, size_of_val(&attr))
                .context("seeding ROOT_AFFILIATION through original pidfd with BPF_NOEXIST")?;
        }
        RootElementOperation::Read => {
            let mut readback = 0u64;
            pidfd_task_storage_lookup_with(map_fd, pidfd, &mut readback, &mut syscall)
                .context("reading back ROOT_AFFILIATION through original pidfd")?;
            if readback != ROOT_AFFILIATION_POSITIVE {
                bail!(
                    "ROOT_AFFILIATION readback {readback} differs from expected positive value {ROOT_AFFILIATION_POSITIVE}"
                );
            }
        }
    }
    Ok(())
}

/// One u64 task-storage element looked up through a pidfd key (flags 0):
/// the kernel resolves the pidfd to its current task, so the answer is for
/// the process generation that descriptor retains. Shared by the
/// ROOT_AFFILIATION readback and the capture facade's TASK_COOKIE query.
/// ENOENT (no element) is returned unchanged for the caller to classify.
pub(in crate::attach) fn pidfd_task_storage_lookup_with(
    map_fd: BorrowedFd<'_>,
    pidfd: BorrowedFd<'_>,
    value: &mut u64,
    mut syscall: impl FnMut(u32, &BpfMapElementAttr, usize) -> std::io::Result<()>,
) -> std::io::Result<()> {
    let key = pidfd.as_raw_fd();
    let attr = BpfMapElementAttr {
        map_fd: map_fd.as_raw_fd() as u32,
        key: (&key as *const i32) as u64,
        value: (value as *mut u64) as u64,
        ..BpfMapElementAttr::default()
    };
    syscall(BPF_MAP_LOOKUP_ELEM, &attr, size_of_val(&attr))
}

/// The real map-element syscall behind the `_with` seams.
pub(in crate::attach) fn bpf_map_element_syscall(
    command: u32,
    attr: &BpfMapElementAttr,
    size: usize,
) -> std::io::Result<()> {
    // SAFETY: the typed key/value and complete zero-reserved attr remain live
    // for this exact map-element syscall invocation.
    let rc = unsafe { libc::syscall(libc::SYS_bpf, command, attr, size) };
    if rc == -1 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

pub(in crate::attach) fn root_affiliation_element(
    map_fd: BorrowedFd<'_>,
    pidfd: BorrowedFd<'_>,
    operation: RootElementOperation,
) -> Result<()> {
    root_affiliation_element_with(map_fd, pidfd, operation, bpf_map_element_syscall)
}

pub(in crate::attach) fn program_array_lookup_result(
    name: &str,
    key: u32,
    value: u32,
    result: std::io::Result<()>,
) -> Result<Option<u32>> {
    match result {
        Ok(()) => Ok(Some(value)),
        Err(error) if error.raw_os_error() == Some(libc::ENOENT) => Ok(None),
        Err(error) => Err(error).with_context(|| format!("reading back {name}[{key}]")),
    }
}

pub(in crate::attach) fn program_array_id(name: &str, map: &Map, key: u32) -> Result<Option<u32>> {
    let data = match map {
        Map::ProgramArray(map) => map,
        other => bail!("refusing to read unexpected {name} map variant {other:?}"),
    };
    let mut value = 0u32;
    let attr = BpfMapElementAttr {
        map_fd: data.fd().as_fd().as_raw_fd() as u32,
        key: (&key as *const u32) as u64,
        value: (&mut value as *mut u32) as u64,
        ..BpfMapElementAttr::default()
    };
    // SAFETY: `key`, `value`, and `attr` stay live for BPF_MAP_LOOKUP_ELEM;
    // the map metadata has already pinned their exact u32 sizes.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            1u32,
            &attr as *const BpfMapElementAttr,
            size_of_val(&attr),
        )
    };
    let result = if rc == -1 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    };
    program_array_lookup_result(name, key, value, result)
}
