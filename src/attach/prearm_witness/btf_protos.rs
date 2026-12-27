//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/attach/prearm_witness.rs

use super::*;
use crate::attach::host_btf::proto::{Value, proto_is_exact};

/// Departure family resolved from kernel BTF.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DepartFamily {
    /// Linux 6.6-7.2: `exit_mm_release` + `exec_mm_release`.
    Pair,
    /// Linux 7.3+: `mm_exit_exec_release`.
    Single,
}

const TASK: Value = Value::StructPointer("task_struct");
const MM: Value = Value::StructPointer("mm_struct");
// The witness hooks read only pointers, so no integer's width matters here.
const INT: Value = Value::AnyInt;

pub(super) fn exit_mm_proto_is_exact(raw: &[u8]) -> bool {
    proto_is_exact(raw, b"exit_mm_release", Value::Void, &[TASK, MM])
}

pub(super) fn mm_exit_exec_proto_is_exact(raw: &[u8]) -> bool {
    proto_is_exact(raw, b"mm_exit_exec_release", Value::Void, &[TASK, MM])
}

pub(super) fn unmap_proto_is_exact(raw: &[u8]) -> bool {
    let vma = Value::StructPointer("vm_area_struct");
    proto_is_exact(raw, b"uprobe_munmap", Value::Void, &[vma, INT, INT])
}

pub(super) fn exit_mmap_proto_is_exact(raw: &[u8]) -> bool {
    proto_is_exact(raw, b"exit_mmap", Value::Void, &[MM])
}

pub(super) fn migrate_proto_is_exact(raw: &[u8]) -> bool {
    let context = Value::StructPointer("cgroup_mgctx");
    proto_is_exact(raw, b"cgroup_migrate", INT, &[TASK, INT, context])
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
