//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach/instance.rs

use super::*;

/// The native hook programs and their kernel attach targets. `copy_vma`'s
/// first argument is a pointer-to-pointer, which no kernel admits as fentry
/// context, so its hook is an fexit reading the returned new VMA (same file,
/// same mm; still under the mremap mmap write lock).
pub(crate) const INSTANCE_PROGRAMS: [(&str, &str); 4] = [
    ("p11_inst_vma_map", "uprobe_mmap"),
    ("p11_inst_vma_unmap", "uprobe_munmap"),
    ("p11_inst_vma_copy", "copy_vma"),
    ("p11_image_exec_release", "exec_mm_release"),
];

/// Hooks attached as fexit; every other instance hook is fentry.
pub(super) const EXIT_PROGRAMS: [&str; 3] = [
    "p11_inst_vma_copy",
    COPY_VMA_RET_PROGRAM,
    EXEC_RELEASE_MMAP_PROGRAM,
];

/// The 7.3+ exec-release hook program and its kernel attach target. Kernels
/// through 7.2 carry `exec_mm_release`; 7.3 removed it, merging exit and exec
/// release into `mm_exit_exec_release`. That merged function also fires on
/// thread exit, where poisoning live continuity would be wrong, so newer
/// kernels hook the success-gated `exec_mmap` exit instead.
pub(crate) const EXEC_RELEASE_MMAP_PROGRAM: &str = "p11_image_mmap_release";

pub(super) const EXEC_RELEASE_MMAP_TARGET: &str = "exec_mmap";

/// Which kernel hook carries exec-release invalidation on this host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ExecReleaseTarget {
    ExecMmRelease,
    ExecMmap,
}

/// The 6/7-argument `copy_vma` hook program. Kernels through the 5-argument
/// shape keep `p11_inst_vma_copy`, which reads the returned new VMA from
/// the fixed fexit slot; newer kernels (stable backports of 838bb60dc215,
/// 7.3+) pass more arguments, so the return slot moves and the hook reads
/// it through `bpf_get_func_ret` instead.
pub(crate) const COPY_VMA_RET_PROGRAM: &str = "p11_inst_vma_retcopy";

/// Which `copy_vma` prototype the host kernel carries: the 5-argument
/// legacy shape or the 6/7-argument extended shape.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CopyVmaTarget {
    Legacy,
    FuncRet,
}

/// The resolved kernel hook set: one `copy_vma` slot, one exec-release slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct HookTargets {
    pub(crate) copy: CopyVmaTarget,
    pub(crate) exec: ExecReleaseTarget,
}

/// The four instance-hook (program, target) triples for resolved targets.
/// The legacy set is [`INSTANCE_PROGRAMS`]; each variant slot swaps only
/// its own program, so four sets exist (two slots of two).
pub(crate) fn active_instance_programs(targets: HookTargets) -> [(&'static str, &'static str); 4] {
    let copy = match targets.copy {
        CopyVmaTarget::Legacy => INSTANCE_PROGRAMS[2],
        CopyVmaTarget::FuncRet => (COPY_VMA_RET_PROGRAM, "copy_vma"),
    };
    let exec = match targets.exec {
        ExecReleaseTarget::ExecMmRelease => INSTANCE_PROGRAMS[3],
        ExecReleaseTarget::ExecMmap => (EXEC_RELEASE_MMAP_PROGRAM, EXEC_RELEASE_MMAP_TARGET),
    };
    [INSTANCE_PROGRAMS[0], INSTANCE_PROGRAMS[1], copy, exec]
}

/// Resolve the exec-release hook from the host BTF: the exact legacy
/// prototype wins when present, keeping older kernels byte-identical;
/// otherwise the exact exec_mmap shape selects the 7.3+ hook. Kernels
/// with neither refuse with the legacy message.
pub(super) fn resolve_exec_release_target(
    host: &super::super::host_btf::HostBtf,
    btf: &Btf,
) -> Result<ExecReleaseTarget> {
    let raw = host
        .original_bytes_for(btf)
        .context("instance hook BTF differs from cached host BTF")?;
    if exec_release_proto_is_exact(raw) {
        return Ok(ExecReleaseTarget::ExecMmRelease);
    }
    if exec_mmap_proto_is_exact(raw) {
        return Ok(ExecReleaseTarget::ExecMmap);
    }
    validate_exec_release_proto(host, btf)?;
    bail!(
        "no exact exec-release hook: exec_mm_release must be void(task_struct *, mm_struct *) or exec_mmap must be int(linux_binprm *)"
    );
}

/// Resolve the `copy_vma` hook from the host BTF: the exact 5-argument
/// legacy prototype keeps the fixed-slot program; the exact 6/7-argument
/// extended shapes select the `bpf_get_func_ret` program. Anything else
/// refuses with the named shapes.
pub(super) fn resolve_copy_vma_target(
    host: &super::super::host_btf::HostBtf,
    btf: &Btf,
) -> Result<CopyVmaTarget> {
    let raw = host
        .original_bytes_for(btf)
        .context("instance hook BTF differs from cached host BTF")?;
    if let Some(kind) = copy_vma_proto_kind(raw) {
        return Ok(kind);
    }
    validate_copy_vma_proto(host, btf)?;
    bail!(
        "no exact copy_vma hook: copy_vma must be struct vm_area_struct *(vmap, addr, len, pgoff[, anon_pgoff], need_rmap_locks[, keep_source])"
    );
}

/// Only the loader constructs this token. It stays inside one Session's
/// preparation/activation path and is consumed by attachment.
pub(super) struct LoadedInstancePrograms {
    pub(super) program_ids: BTreeMap<&'static str, u32>,
    pub(super) targets: HookTargets,
}

pub(super) fn load_instance_programs_with<S>(
    state: &mut S,
    targets: HookTargets,
    mut load: impl FnMut(&mut S, &'static str, &'static str) -> Result<u32>,
) -> Result<LoadedInstancePrograms> {
    let mut program_ids = BTreeMap::new();
    for (program, hook_target) in active_instance_programs(targets) {
        let id = load(state, program, hook_target)?;
        ensure!(
            id != 0 && !program_ids.values().any(|existing| *existing == id),
            "loaded image hook program IDs unavailable or collide"
        );
        program_ids.insert(program, id);
    }
    Ok(LoadedInstancePrograms {
        program_ids,
        targets,
    })
}

pub(super) fn attach_loaded_instance_programs_with<S>(
    loaded: LoadedInstancePrograms,
    state: &mut S,
    mut attach: impl FnMut(&mut S, &'static str, &'static str) -> Result<()>,
) -> Result<()> {
    for (program, target) in active_instance_programs(loaded.targets) {
        attach(state, program, target)?;
    }
    Ok(())
}

#[derive(Debug)]
pub(super) enum HookLink {
    Entry(FEntryLinkId),
    Exit(FExitLinkId),
}

/// Produced once during same-object preparation, consumed once after freezes
/// and mandatory lifecycle attachment. No constructor escapes this owner.
pub(in crate::attach) struct PreparedInstanceTracking {
    pub(super) programs: std::result::Result<LoadedInstancePrograms, HookPreparationRefusal>,
}

pub(super) struct HookPreparationRefusal {
    pub(super) cause: InstanceHooksCause,
    pub(super) reason: String,
}
