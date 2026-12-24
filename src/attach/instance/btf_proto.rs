//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach/instance.rs

use super::*;
use crate::attach::host_btf::decode::{
    BTF_KIND_FUNC_PROTO, BTF_KIND_INT, BTF_KIND_PTR, Types, kind, word,
};
use crate::bpf_maps::map_key;

/// Verify the actual BTF prototype rather than accepting the function name
/// alone. This is separate from the no-LTO cross-file call coverage premise.
pub(in crate::attach) fn validate_exec_release_proto(
    host: &super::super::host_btf::HostBtf,
    btf: &Btf,
) -> Result<()> {
    let raw = host
        .original_bytes_for(btf)
        .context("instance hook BTF differs from cached host BTF")?;
    ensure!(
        exec_release_proto_is_exact(raw),
        "no exact exec-release hook: exec_mm_release must be void(task_struct *, mm_struct *) or exec_mmap must be int(linux_binprm *)"
    );
    Ok(())
}

/// Verify the actual `copy_vma` BTF prototype rather than accepting the
/// function name alone: exactly one `copy_vma` with the exact 5-argument
/// legacy or 6/7-argument extended shape.
pub(super) fn validate_copy_vma_proto(
    host: &super::super::host_btf::HostBtf,
    btf: &Btf,
) -> Result<()> {
    let raw = host
        .original_bytes_for(btf)
        .context("instance hook BTF differs from cached host BTF")?;
    ensure!(
        copy_vma_proto_kind(raw).is_some(),
        "no exact copy_vma hook: copy_vma must be struct vm_area_struct *(vmap, addr, len, pgoff[, anon_pgoff], need_rmap_locks[, keep_source])"
    );
    Ok(())
}

pub(in crate::attach) fn exec_release_proto_is_exact(raw: &[u8]) -> bool {
    let checked = || -> Option<bool> {
        let types = Types::parse(raw)?;
        let proto = types.function_proto(b"exec_mm_release")?;
        if word(proto, 4)? != (BTF_KIND_FUNC_PROTO << 24 | 2) || word(proto, 8)? != 0 {
            return Some(false);
        }
        Some(
            types.is_struct_pointer(word(proto, 16)?, b"task_struct")
                && types.is_struct_pointer(word(proto, 24)?, b"mm_struct"),
        )
    };
    checked().unwrap_or(false)
}

/// Whether the host BTF carries exactly one `exec_mmap` with the exact
/// int(linux_binprm *) prototype the 7.3+ hook needs: one argument, so the
/// fexit return slot is ctx[1], and an integer return, so zero means the new
/// mm installed. Mirrors [`exec_release_proto_is_exact`].
pub(super) fn exec_mmap_proto_is_exact(raw: &[u8]) -> bool {
    let checked = || -> Option<bool> {
        let types = Types::parse(raw)?;
        let proto = types.function_proto(b"exec_mmap")?;
        if word(proto, 4)? != (BTF_KIND_FUNC_PROTO << 24 | 1) {
            return Some(false);
        }
        let ret = types.resolve(word(proto, 8)?)?;
        if kind(ret)? != BTF_KIND_INT {
            return Some(false);
        }
        // exec_mmap returns int: a 4-byte signed INT, so the hook's
        // (int)ctx[1] success check reads the whole return and nothing else.
        if word(ret, 8)? != 4 || word(ret, 12)? != 0x0100_0020 {
            return Some(false);
        }
        Some(types.is_struct_pointer(word(proto, 16)?, b"linux_binprm"))
    };
    checked().unwrap_or(false)
}

/// Which exact `copy_vma` prototype the host BTF carries, if any: the
/// 5-argument legacy shape (fixed fexit slot `ctx[5]`) or the 6/7-argument
/// extended shape (`keep_source` from the stable backports of
/// 838bb60dc215, `anon_pgoff` from 7.3; the return slot moves, so the hook
/// reads it through `bpf_get_func_ret`). All three spell the return as
/// `struct vm_area_struct *`, `vmap` as a double pointer to it, the
/// offsets as 8-byte unsigned (`pgoff_t`), `need_rmap_locks` as `bool *`
/// and `keep_source` as `bool`.
pub(super) fn copy_vma_proto_kind(raw: &[u8]) -> Option<CopyVmaTarget> {
    let checked = || -> Option<Option<CopyVmaTarget>> {
        let types = Types::parse(raw)?;
        // An 8-byte unsigned offset (`pgoff_t`): INT, no encoding, 64 bits.
        let ulong = |id: u32| -> Option<bool> {
            let node = types.resolve(id)?;
            Some(
                kind(node)? == BTF_KIND_INT
                    && word(node, 8)? == 8
                    && word(node, 12)? == 0x0000_0040,
            )
        };
        // A kernel `bool` (through the `bool` typedef or spelled `_Bool`
        // directly): 1-byte BOOL-encoded INT, never a plain char.
        let boolean = |id: u32| -> Option<bool> {
            let node = types.resolve(id)?;
            Some(
                kind(node)? == BTF_KIND_INT
                    && word(node, 8)? == 1
                    && word(node, 12)? == 0x0400_0008,
            )
        };
        let vma_double_pointee = |id: u32| -> Option<bool> {
            let outer = types.resolve(id)?;
            if kind(outer)? != BTF_KIND_PTR {
                return Some(false);
            }
            Some(types.is_struct_pointer(word(outer, 8)?, b"vm_area_struct"))
        };
        let bool_pointee = |id: u32| -> Option<bool> {
            let pointer = types.resolve(id)?;
            if kind(pointer)? != BTF_KIND_PTR {
                return Some(false);
            }
            boolean(word(pointer, 8)?)
        };
        let proto = types.function_proto(b"copy_vma")?;
        let arity = word(proto, 4)?;
        let count = (arity & 65535) as usize;
        if kind(proto)? != BTF_KIND_FUNC_PROTO || !matches!(count, 5..=7) {
            return Some(None);
        }
        if !types.is_struct_pointer(word(proto, 8)?, b"vm_area_struct") {
            return Some(None);
        }
        let arg = |index: usize| -> Option<u32> { word(proto, 16 + index.checked_mul(8)?) };
        if !vma_double_pointee(arg(0)?)? {
            return Some(None);
        }
        // (addr, len, pgoff) are always next; the 7-argument shape adds
        // anon_pgoff, then need_rmap_locks, then the by-value keep_source
        // on the extended shapes only.
        let mut next = 1;
        for _ in 0..3 {
            if !ulong(arg(next)?)? {
                return Some(None);
            }
            next += 1;
        }
        if count == 7 {
            if !ulong(arg(next)?)? {
                return Some(None);
            }
            next += 1;
        }
        if !bool_pointee(arg(next)?)? {
            return Some(None);
        }
        next += 1;
        if count >= 6 {
            if !boolean(arg(next)?)? {
                return Some(None);
            }
            next += 1;
        }
        if next != count {
            return Some(None);
        }
        Some(if count == 5 {
            Some(CopyVmaTarget::Legacy)
        } else {
            Some(CopyVmaTarget::FuncRet)
        })
    };
    checked().unwrap_or(None)
}

/// The calibration protocol: arm `INSTANCE_CALIB` with this thread, map one
/// page of the pinned fd, and require the hook's record of exactly that
/// mapping start. The recorded `{s_dev, i_ino}` is the kernel identity every
/// hook will compute for this file: the filesystem-wide `s_dev` (shared by
/// every btrfs subvolume, not the subvolume's anonymous device) and the
/// real inode.
/// Calibrates the kernel file key of the held `file` from the observer's own
/// mapping and records that mapping's `/proc/self/map_files` identity. The key
/// (`s_dev`, `i_ino`) may collide across btrfs subvolumes or overlay layers;
/// the identity is what a scan compares, resolved by the same kernel path as
/// the target's `/proc/<pid>/map_files` entries.
/// The file is the one already held: a new open would ask the filesystem
/// again, and a hung FUSE or NFS server would block it.
pub(super) fn calibrate(
    ebpf: &mut Ebpf,
    file: &File,
) -> Result<(InstanceFileKey, MappedFileIdentity)> {
    // SAFETY: gettid has no preconditions.
    let tid = unsafe { libc::syscall(libc::SYS_gettid) } as u32;
    let mut calib: Array<_, InstanceCalib> = Array::try_from(
        ebpf.map_mut(map_key!("INSTANCE_CALIB"))
            .context("INSTANCE_CALIB map")?,
    )?;
    calib.set(
        0,
        InstanceCalib {
            tid,
            ..InstanceCalib::default()
        },
        0,
    )?;
    let result = (|| -> Result<(InstanceFileKey, MappedFileIdentity)> {
        // SAFETY: a fresh private read-only mapping of an open regular file;
        // it is unmapped below and never dereferenced.
        let address = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                4096,
                libc::PROT_READ,
                libc::MAP_PRIVATE,
                file.as_raw_fd(),
                0,
            )
        };
        ensure!(
            address != libc::MAP_FAILED,
            "calibration mmap: {}",
            std::io::Error::last_os_error()
        );
        let identity = map_file_identity(
            Path::new("/proc/self/map_files"),
            address as u64,
            address as u64 + 4096,
        );
        // SAFETY: exactly the mapping created above.
        unsafe { libc::munmap(address, 4096) };
        let identity = identity.map_err(anyhow::Error::msg)?;
        let record = calib.get(&0, 0)?;
        ensure!(
            record.hits == 1 && record.vm_start == address as u64,
            "calibration hook did not record the observer mapping (hits {})",
            record.hits
        );
        ensure!(record.ino != 0, "calibration recorded inode 0");
        Ok((
            InstanceFileKey {
                dev: record.dev,
                ino: record.ino,
            },
            identity,
        ))
    })();
    calib.set(0, InstanceCalib::default(), 0)?;
    result
}

/// Maps-selection keys for a watched object: the pin's raw keys plus the
/// calibration kernel key (`s_dev`, `i_ino`). Before upstream 3efdc78fdc21
/// (v6.8), /proc/PID/maps shows an overlayfs-backed mapping under the
/// backing file's (device, inode), which the mountinfo-derived raw key
/// never matches; the calibration pair is exactly what those kernels show
/// (both read `vm_file->f_inode`; maps probed on 6.6.157 for upper-only
/// and lower-layer files; joins proven live for upper-only). On 6.8+ the
/// raw key matches and the calibration key is normally dead. Pre-6.8 the
/// key also selects other mounts of the same lower file (shared backing
/// line, probed `(52, 11)` on both mounts on 6.6); on 6.8+ it matches
/// only direct mappings of the backing filesystem. Identity confirmation
/// still gates every selected candidate, so such extras cost extra
/// `map_files` stats (a failing stat refuses the scan); no false join
/// beyond what the raw key already admits on 6.8+ (a second mount
/// compares unequal: `(66, 11)` vs `(68, 11)` on 6.6, `(69, 11)` vs
/// `(71, 11)` on 7.0).
pub(in crate::attach) fn maps_keys_for_watch(
    mut raw: Vec<ObjectKey>,
    calib: InstanceFileKey,
) -> Vec<ObjectKey> {
    // The hook reports the raw kernel `s_dev`, not a userspace `st_dev`,
    // so `libc::major`/`libc::minor` would misread it.
    let device = scopekit_identity::KernelDev::from_word(calib.dev).decode();
    raw.push(ObjectKey {
        device: Device {
            major: device.major,
            minor: device.minor,
        },
        inode: calib.ino,
    });
    raw.sort();
    raw.dedup();
    raw
}

/// `stat()` of one `map_files` entry: the identity of the file that VMA maps.
pub(super) fn map_file_identity(
    map_files: &Path,
    start: u64,
    end: u64,
) -> std::result::Result<MappedFileIdentity, String> {
    use std::os::unix::fs::MetadataExt;
    let link = map_files.join(format!("{start:x}-{end:x}"));
    let metadata = std::fs::metadata(&link)
        .map_err(|error| format!("identity of mapped range {start:x}-{end:x}: {error}"))?;
    Ok(MappedFileIdentity {
        dev: metadata.dev(),
        ino: metadata.ino(),
    })
}
