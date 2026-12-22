//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach/prearm_witness.rs

use super::*;
use crate::attach::host_btf::decode::{BTF_KIND_FUNC_PROTO, BTF_KIND_INT, Types, kind, word};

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
    let checked = || -> Option<bool> {
        let types = Types::parse(raw)?;
        let proto = types.function_proto(func)?;
        if kind(proto)? != BTF_KIND_FUNC_PROTO {
            return Some(false);
        }
        let vlen = (word(proto, 4)? & 65535) as usize;
        if vlen != params.len() {
            return Some(false);
        }
        let ret_id = word(proto, 8)?;
        if ret_int {
            let ret = types.resolve(ret_id)?;
            if kind(ret)? != BTF_KIND_INT {
                return Some(false);
            }
        } else if ret_id != 0 {
            return Some(false);
        }
        for (index, want) in params.iter().enumerate() {
            let param_id = word(proto, 16 + index * 8)?;
            match want {
                Param::Int => {
                    if kind(types.resolve(param_id)?)? != BTF_KIND_INT {
                        return Some(false);
                    }
                }
                Param::Ptr(struct_name) => {
                    if !types.is_struct_pointer(param_id, struct_name.as_bytes()) {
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
