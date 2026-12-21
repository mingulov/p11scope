//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach/prearm_witness.rs

use super::*;

/// Departure family resolved from kernel BTF.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DepartFamily {
    /// Linux 6.6-7.2: `exit_mm_release` + `exec_mm_release`.
    Pair,
    /// Linux 7.3+: `mm_exit_exec_release`.
    Single,
}

/// Raw BTF prototype checker following the `instance.rs` precedent: exact
/// FUNC name (exactly one), arity, return void/int, and for pointer params
/// the pointee struct name; scalar params must be integers (typedefs
/// resolved, so `bool` passes as Int).
pub(super) fn btf_proto_is_exact(raw: &[u8], func: &[u8], ret_int: bool, params: &[Param]) -> bool {
    let word = |bytes: &[u8], at: usize| -> Option<u32> {
        Some(u32::from_le_bytes(
            bytes.get(at..at.checked_add(4)?)?.try_into().ok()?,
        ))
    };
    let checked = || -> Option<bool> {
        if raw.get(..4)? != [0x9f, 0xeb, 1, 0] {
            return Some(false);
        }
        let header = word(raw, 4)? as usize;
        if header < 24 {
            return Some(false);
        }
        let type_start = header.checked_add(word(raw, 8)? as usize)?;
        let type_end = type_start.checked_add(word(raw, 12)? as usize)?;
        let string_start = header.checked_add(word(raw, 16)? as usize)?;
        let string_end = string_start.checked_add(word(raw, 20)? as usize)?;
        let types = raw.get(type_start..type_end)?;
        let strings = raw.get(string_start..string_end)?;
        let name = |offset: u32| -> Option<&[u8]> {
            let tail = strings.get(offset as usize..)?;
            Some(&tail[..tail.iter().position(|byte| *byte == 0)?])
        };
        let mut nodes = vec![&[][..]];
        let mut cursor = 0usize;
        while cursor < types.len() {
            let record = types.get(cursor..)?;
            let info = word(record, 4)?;
            let kind = (info >> 24) & 31;
            let count = (info & 65535) as usize;
            let extra = match kind {
                0 | 2 | 7 | 8 | 9 | 10 | 11 | 12 | 16 | 18 => 0,
                1 | 14 | 17 => 4,
                3 => 12,
                4 | 5 | 15 | 19 => count.checked_mul(12)?,
                6 | 13 => count.checked_mul(8)?,
                _ => return Some(false),
            };
            let length = 12usize.checked_add(extra)?;
            nodes.push(record.get(..length)?);
            cursor = cursor.checked_add(length)?;
        }
        let resolve = |mut id: u32| -> Option<&[u8]> {
            for _ in 0..32 {
                let node = *nodes.get(id as usize)?;
                let kind = (word(node, 4)? >> 24) & 31;
                if !matches!(kind, 8 | 9 | 10 | 11 | 18) {
                    return Some(node);
                }
                id = word(node, 8)?;
            }
            None
        };
        let node_kind = |node: &[u8]| -> Option<u32> { Some((word(node, 4)? >> 24) & 31) };
        let mut functions = nodes.iter().skip(1).filter(|node| {
            word(node, 4).is_some_and(|info| (info >> 24) & 31 == 12)
                && word(node, 0).and_then(name) == Some(func)
        });
        let function = functions.next()?;
        if functions.next().is_some() {
            return Some(false);
        }
        let proto = resolve(word(function, 8)?)?;
        if node_kind(proto)? != 13 {
            return Some(false);
        }
        let vlen = (word(proto, 4)? & 65535) as usize;
        if vlen != params.len() {
            return Some(false);
        }
        let ret_id = word(proto, 8)?;
        if ret_int {
            let ret = resolve(ret_id)?;
            if node_kind(ret)? != 1 {
                return Some(false);
            }
        } else if ret_id != 0 {
            return Some(false);
        }
        for (index, want) in params.iter().enumerate() {
            let param_id = word(proto, 16 + index * 8)?;
            match want {
                Param::Int => {
                    let param = resolve(param_id)?;
                    if node_kind(param)? != 1 {
                        return Some(false);
                    }
                }
                Param::Ptr(struct_name) => {
                    let pointer = resolve(param_id)?;
                    if node_kind(pointer)? != 2 {
                        return Some(false);
                    }
                    let target = resolve(word(pointer, 8)?)?;
                    if node_kind(target)? != 4 {
                        return Some(false);
                    }
                    if name(word(target, 0)?)? != struct_name.as_bytes() {
                        return Some(false);
                    }
                }
            }
        }
        Some(true)
    };
    checked().unwrap_or(false)
}

#[derive(Clone, Copy)]
pub(super) enum Param {
    Int,
    Ptr(&'static str),
}

pub(super) fn exit_mm_proto_is_exact(raw: &[u8]) -> bool {
    btf_proto_is_exact(
        raw,
        b"exit_mm_release",
        false,
        &[Param::Ptr("task_struct"), Param::Ptr("mm_struct")],
    )
}

pub(super) fn mm_exit_exec_proto_is_exact(raw: &[u8]) -> bool {
    btf_proto_is_exact(
        raw,
        b"mm_exit_exec_release",
        false,
        &[Param::Ptr("task_struct"), Param::Ptr("mm_struct")],
    )
}

pub(super) fn unmap_proto_is_exact(raw: &[u8]) -> bool {
    btf_proto_is_exact(
        raw,
        b"uprobe_munmap",
        false,
        &[Param::Ptr("vm_area_struct"), Param::Int, Param::Int],
    )
}

pub(super) fn exit_mmap_proto_is_exact(raw: &[u8]) -> bool {
    btf_proto_is_exact(raw, b"exit_mmap", false, &[Param::Ptr("mm_struct")])
}

pub(super) fn migrate_proto_is_exact(raw: &[u8]) -> bool {
    btf_proto_is_exact(
        raw,
        b"cgroup_migrate",
        true,
        &[
            Param::Ptr("task_struct"),
            Param::Int,
            Param::Ptr("cgroup_mgctx"),
        ],
    )
}

/// Resolve the departure family from raw host BTF: exactly one of the
/// 6.6-7.2 pair or the 7.3+ single, each with an exact prototype.
pub(crate) fn resolve_depart_family(raw_btf: &[u8]) -> Result<DepartFamily, Unavailable> {
    let pair = exit_mm_proto_is_exact(raw_btf)
        && super::super::instance::exec_release_proto_is_exact(raw_btf);
    let single = mm_exit_exec_proto_is_exact(raw_btf);
    match (pair, single) {
        (true, false) => Ok(DepartFamily::Pair),
        (false, true) => Ok(DepartFamily::Single),
        _ => Err(Unavailable::Btf(
            "no exact departure family: need the exit/exec pair or the single".into(),
        )),
    }
}

/// Check every witness target prototype; `need_migrate` is true for
/// `--cgroup` only. The departure family must resolve exactly.
pub(crate) fn check_target_protos(raw_btf: &[u8], need_migrate: bool) -> Result<(), Unavailable> {
    if !unmap_proto_is_exact(raw_btf) {
        return Err(Unavailable::Btf(
            "no exact uprobe_munmap hook: void(vm_area_struct *, start, end)".into(),
        ));
    }
    if !exit_mmap_proto_is_exact(raw_btf) {
        return Err(Unavailable::Btf(
            "no exact exit_mmap hook: void(mm_struct *)".into(),
        ));
    }
    if need_migrate && !migrate_proto_is_exact(raw_btf) {
        return Err(Unavailable::Btf(
            "no exact cgroup_migrate hook: int(task_struct *, threadgroup, cgroup_mgctx *)".into(),
        ));
    }
    resolve_depart_family(raw_btf).map(|_| ())
}
