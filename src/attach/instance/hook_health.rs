//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/attach/instance.rs

use super::*;
use crate::attach::bpf_sys::BPF_OBJ_GET_INFO_BY_FD;

/// `bpf_prog_info` prefix through `recursion_misses` (offset 208, Linux
/// 5.12+); the kernel fills only the supplied length.
#[repr(C)]
pub(super) struct ProgInfoPrefix {
    pub(super) head: [u8; 192],
    pub(super) run_time_ns: u64,
    pub(super) run_cnt: u64,
    pub(super) recursion_misses: u64,
}

#[repr(C)]
#[derive(Default)]
pub(super) struct ObjInfoAttr {
    pub(super) bpf_fd: u32,
    pub(super) info_len: u32,
    pub(super) info: u64,
}

pub(super) fn prog_stats(fd: BorrowedFd<'_>) -> Result<HookStats> {
    let mut info = ProgInfoPrefix {
        head: [0; 192],
        run_time_ns: 0,
        run_cnt: 0,
        recursion_misses: 0,
    };
    let mut attr = ObjInfoAttr {
        bpf_fd: fd.as_raw_fd() as u32,
        info_len: size_of_val(&info) as u32,
        info: (&mut info as *mut ProgInfoPrefix) as u64,
    };
    // SAFETY: BPF_OBJ_GET_INFO_BY_FD with a live attr and buffer.
    let rc = unsafe {
        crate::attach::bpf_sys::bpf_raw(
            BPF_OBJ_GET_INFO_BY_FD,
            &mut attr as *mut ObjInfoAttr,
            size_of_val(&attr),
        )
    };
    if rc == -1 {
        return Err(std::io::Error::last_os_error()).context("BPF_OBJ_GET_INFO_BY_FD");
    }
    decode_prog_stats(&info, attr.info_len)
}

pub(super) fn decode_prog_stats(info: &ProgInfoPrefix, reported_len: u32) -> Result<HookStats> {
    ensure!(
        reported_len >= 216,
        "program info omits recursion-miss statistics"
    );
    Ok(HookStats {
        program_id: u32::from_ne_bytes(info.head[4..8].try_into().unwrap()),
        run_time_ns: info.run_time_ns,
        run_cnt: info.run_cnt,
        recursion_misses: info.recursion_misses,
    })
}

/// The production health decision shared by activation and later audits.
pub(super) fn validate_hook_health_with(
    link_count: usize,
    expected: Option<&BTreeMap<&'static str, u32>>,
    read_ftrace: impl FnOnce() -> Result<String>,
    read_stats: impl FnOnce() -> Result<Vec<(&'static str, HookStats)>>,
) -> Result<BTreeMap<&'static str, u32>> {
    check_hook_links(link_count)?;
    check_ftrace(&read_ftrace()?)?;
    let mut ids = BTreeMap::new();
    for (name, stats) in read_stats()? {
        check_hook_stat(expected, name, &stats)?;
        ensure!(
            ids.insert(name, stats.program_id).is_none(),
            "image hook identity/statistics unavailable"
        );
    }
    check_hook_ids(ids.values().copied())?;
    Ok(ids)
}

/// Every instance hook is attached.
pub(super) fn check_hook_links(link_count: usize) -> Result<()> {
    ensure!(
        link_count == INSTANCE_PROGRAMS.len(),
        "partial image hook attachment"
    );
    Ok(())
}

/// The ftrace switch the hooks need is on.
pub(super) fn check_ftrace(enabled: &str) -> Result<()> {
    ensure!(
        scopekit_hostenv::kernel::ftrace_on(enabled),
        "ftrace must be enabled for image continuity"
    );
    Ok(())
}

/// One hook program's statistics name a known program with its loaded
/// identity. A load baseline names the active hook set (legacy or
/// 7.3+); without one only the legacy names validate.
pub(super) fn check_hook_stat(
    expected: Option<&BTreeMap<&'static str, u32>>,
    name: &str,
    stats: &HookStats,
) -> Result<()> {
    let known = match expected {
        Some(baseline) => baseline.contains_key(name),
        None => INSTANCE_PROGRAMS
            .iter()
            .any(|(required, _)| *required == name),
    };
    ensure!(
        stats.program_id != 0 && known,
        "image hook identity/statistics unavailable"
    );
    if let Some(expected) = expected {
        ensure!(
            expected.get(name) == Some(&stats.program_id),
            "image hook identity changed"
        );
    }
    Ok(())
}

/// The complete hook set: one distinct program ID per instance hook.
pub(super) fn check_hook_ids(ids: impl Iterator<Item = u32>) -> Result<()> {
    let ids: Vec<u32> = ids.collect();
    ensure!(
        ids.len() == INSTANCE_PROGRAMS.len(),
        "missing image hook statistics"
    );
    ensure!(
        ids.iter()
            .copied()
            .collect::<std::collections::BTreeSet<_>>()
            .len()
            == ids.len(),
        "image hook program IDs collide"
    );
    Ok(())
}

/// One hook's recursion-miss counter against the last audit's
/// baseline: whether it grew. A counter that went backwards is
/// permanent.
pub(super) fn check_hook_miss(now: u64, before: u64) -> Result<bool> {
    ensure!(now >= before, "image hook miss counter regressed");
    Ok(now > before)
}

/// The fault and sticky cells an audit may accept.
pub(super) fn check_fault_cells(sticky: u64, fault: u64) -> Result<()> {
    ensure!(
        sticky == 0 && fault <= u64::from(u32::MAX),
        "instance continuity fault/exhaustion"
    );
    Ok(())
}

pub(super) fn activate_image_coverage_with(
    coverage: &super::super::image_query::CoverageControl,
    query_refusal: Option<&str>,
    attach_and_read: impl FnOnce() -> Result<BTreeMap<&'static str, u32>>,
) -> Result<BTreeMap<&'static str, u32>> {
    let result = (|| {
        if let Some(reason) = query_refusal {
            bail!("image continuity query unavailable: {reason}");
        }
        let ids = attach_and_read()?;
        coverage.enable()?;
        Ok(ids)
    })();
    if result.is_err() {
        coverage.fail();
    }
    result
}

/// One step of the stepped, read-only health audit (see
/// `InstanceTracking::audit_step`): step 0 reads the ftrace switch, one
/// step per hook program reads its statistics, then the sticky cell,
/// then the fault cell. Each step starts at most one of the injected
/// native reads. A grown miss is `Moved` (no raise, no baseline move);
/// any failed read or check latches coverage and is `Failed`.
#[allow(clippy::too_many_arguments)] // Each live read stays an injectable seam for the stepped-audit twins.
pub(in crate::attach) fn audit_image_hooks_step_with(
    coverage: &super::super::image_query::CoverageControl,
    active: bool,
    link_count: usize,
    expected: &BTreeMap<&'static str, u32>,
    names: &[&'static str],
    walk: &mut crate::semantic_capture::HealthWalk,
    read_ftrace: impl FnOnce() -> Result<String>,
    read_stat: impl FnOnce(&'static str) -> Result<HookStats>,
    baseline: impl FnOnce(&'static str) -> Result<u64>,
    read_sticky: impl FnOnce() -> Result<u64>,
    read_fault: impl FnOnce() -> Result<u64>,
) -> crate::semantic_capture::HealthStep {
    use crate::semantic_capture::HealthStep;
    let result = (|| -> Result<HealthStep> {
        ensure!(active && coverage.enabled(), "image continuity unavailable");
        ensure!(
            names.len() == walk.ids.len(),
            "image hook identity/statistics unavailable"
        );
        let step = walk.step as usize;
        walk.step = walk.step.saturating_add(1);
        if step == 0 {
            check_hook_links(link_count)?;
            check_ftrace(&read_ftrace()?)?;
            return Ok(HealthStep::More);
        }
        if let Some(&name) = names.get(step - 1) {
            let stats = read_stat(name)?;
            check_hook_stat(Some(expected), name, &stats)?;
            walk.ids[step - 1] = stats.program_id;
            walk.grew |= check_hook_miss(stats.recursion_misses, baseline(name)?)?;
            if step == names.len() {
                check_hook_ids(walk.ids.iter().copied())?;
                if walk.grew {
                    return Ok(HealthStep::Moved);
                }
            }
            return Ok(HealthStep::More);
        }
        if step == names.len() + 1 {
            walk.sticky = read_sticky()?;
            return Ok(HealthStep::More);
        }
        let fault = read_fault()?;
        check_fault_cells(walk.sticky, fault)?;
        ensure!(
            coverage.enabled(),
            "image continuity failed during health audit"
        );
        Ok(HealthStep::Read {
            fault,
            sticky: walk.sticky,
        })
    })();
    result.unwrap_or_else(|_| {
        coverage.fail();
        HealthStep::Failed
    })
}

#[allow(clippy::too_many_arguments)] // Each live read stays an injectable seam for the latch and fault-era twins.
pub(in crate::attach) fn audit_image_hooks_with(
    coverage: &super::super::image_query::CoverageControl,
    active: bool,
    link_count: usize,
    expected: &BTreeMap<&'static str, u32>,
    read_ftrace: impl FnOnce() -> Result<String>,
    read_stats: impl FnOnce() -> Result<Vec<(&'static str, HookStats)>>,
    read_faults: impl FnOnce() -> Result<(u64, u64)>,
    misses: &mut BTreeMap<&'static str, u64>,
    raise_fault: impl FnOnce() -> Result<u64>,
) -> Result<bool> {
    let result = (|| {
        ensure!(active && coverage.enabled(), "image continuity unavailable");
        let mut seen = BTreeMap::new();
        validate_hook_health_with(link_count, Some(expected), read_ftrace, || {
            let stats = read_stats()?;
            for (name, stat) in &stats {
                seen.insert(*name, stat.recursion_misses);
            }
            Ok(stats)
        })?;
        // A recursion miss is one skipped hook run (a preempted trampoline
        // on a busy host), so some mapping change went unrecorded. That is
        // a fault, not lost coverage: raise the era before reading it, so
        // every call stamped across the miss (collected before this audit)
        // fails as a counted coverage fault and later calls re-prove. A
        // counter that went backwards, or a failed raise, stays permanent.
        //
        // The exec-release hook is no exception. A skipped run leaves the
        // image record of the ended program READY, but every reader of that
        // record, and every call, also carries the leader's `self_exec_id`,
        // which the kernel raises before the new program runs its first
        // instruction. So the stale record can only mislead a scan or a
        // receipt that reads the process between the two. The raise drops
        // what those proved, for every process; one made later in that gap
        // is never used: the ended program makes no more calls, and those it
        // made carry the older fault number, so they cannot join it.
        let mut grew = false;
        for (name, now) in &seen {
            grew |= check_hook_miss(*now, misses.get(name).copied().unwrap_or(0))?;
        }
        if grew {
            raise_fault()?;
        }
        *misses = seen;
        let (sticky, fault) = read_faults()?;
        check_fault_cells(sticky, fault)?;
        ensure!(
            coverage.enabled(),
            "image continuity failed during health audit"
        );
        Ok(grew)
    })();
    if result.is_err() {
        coverage.fail();
    }
    result
}

/// One audit of an otherwise healthy hook set whose skip counters stand at
/// `skipped`, by the rule the Session follows.
#[cfg(test)]
pub(crate) fn audit_skips_for_test(
    skipped: &BTreeMap<&'static str, u64>,
    baseline: &mut BTreeMap<&'static str, u64>,
    raise: impl FnOnce(),
) -> Result<bool> {
    let mut names = INSTANCE_PROGRAMS.map(|(name, _)| name);
    if skipped.contains_key(EXEC_RELEASE_MMAP_PROGRAM) {
        names[3] = EXEC_RELEASE_MMAP_PROGRAM;
    }
    assert!(skipped.keys().all(|name| names.contains(name)));
    let stats = names.iter().zip(1..).map(|(name, program_id)| {
        let recursion_misses = skipped.get(name).copied().unwrap_or(0);
        let stats = HookStats {
            program_id,
            recursion_misses,
            ..HookStats::default()
        };
        (*name, stats)
    });
    audit_image_hooks_with(
        &super::super::image_query::CoverageControl::test_owner(true),
        true,
        names.len(),
        &names.into_iter().zip(1..).collect(),
        || Ok("1".into()),
        || Ok(stats.collect()),
        || Ok((0, 0)),
        baseline,
        || {
            raise();
            Ok(1)
        },
    )
}
