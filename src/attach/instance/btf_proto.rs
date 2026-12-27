//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/attach/instance.rs

use super::*;
use crate::attach::host_btf::decode::{BTF_KIND_FUNC_PROTO, Types, kind, word};
use crate::attach::host_btf::proto::{IntShape, Value, proto_is_exact, proto_matches};
use crate::bpf_maps::map_key;
use scopekit_identity::file::map_files::OwnPage;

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
    proto_is_exact(
        raw,
        b"exec_mm_release",
        Value::Void,
        &[
            Value::StructPointer("task_struct"),
            Value::StructPointer("mm_struct"),
        ],
    )
}

/// Whether the host BTF carries exactly one `exec_mmap` with the exact
/// int(linux_binprm *) prototype the 7.3+ hook needs: one argument, so the
/// fexit return slot is ctx[1], and an integer return, so zero means the new
/// mm installed.
pub(super) fn exec_mmap_proto_is_exact(raw: &[u8]) -> bool {
    // exec_mmap returns int: a 4-byte signed INT, so the hook's (int)ctx[1]
    // success check reads the whole return and nothing else.
    let int = IntShape {
        bytes: 4,
        data: 0x0100_0020,
    };
    proto_is_exact(
        raw,
        b"exec_mmap",
        Value::Int(int),
        &[Value::StructPointer("linux_binprm")],
    )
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
    let types = Types::parse(raw)?;
    let proto = types.function_proto(b"copy_vma")?;
    let count = (word(proto, 4)? & 65535) as usize;
    if kind(proto)? != BTF_KIND_FUNC_PROTO || !matches!(count, 5..=7) {
        return None;
    }
    let args = copy_vma_args(count);
    let ret = Value::StructPointer("vm_area_struct");
    proto_matches(&types, proto, ret, &args).then_some(if count == 5 {
        CopyVmaTarget::Legacy
    } else {
        CopyVmaTarget::FuncRet
    })
}

/// The arguments of the `copy_vma` shape that has `count` (5 to 7) of them.
fn copy_vma_args(count: usize) -> Vec<Value> {
    // An 8-byte unsigned offset (`pgoff_t`): INT, no encoding, 64 bits.
    let ulong = Value::Int(IntShape {
        bytes: 8,
        data: 0x0000_0040,
    });
    // A kernel `bool` (through the `bool` typedef or spelled `_Bool`
    // directly): 1-byte BOOL-encoded INT, never a plain char.
    let boolean = IntShape {
        bytes: 1,
        data: 0x0400_0008,
    };
    // (vmap, addr, len, pgoff) first; the 7-argument shape adds anon_pgoff,
    // then need_rmap_locks, then the by-value keep_source on the extended
    // shapes only.
    let mut args = vec![Value::StructDoublePointer("vm_area_struct")];
    args.extend([ulong; 3]);
    if count == 7 {
        args.push(ulong);
    }
    args.push(Value::IntPointer(boolean));
    if count >= 6 {
        args.push(Value::Int(boolean));
    }
    args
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
#[allow(clippy::disallowed_methods, reason = "gettid calls, not pidfd ones")]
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
        let page = OwnPage::of(file).context("calibration mmap")?;
        let address = page.start();
        let identity = page
            .mapped_file()
            .context("identity of the calibration mapping")?
            .identity
            .into();
        drop(page);
        let record = calib.get(&0, 0)?;
        ensure!(
            record.hits == 1 && record.vm_start == address,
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
    raw.push(scopekit_identity::KernelFileId::from_word(calib.dev, calib.ino).row_key());
    raw.sort();
    raw.dedup();
    raw
}
