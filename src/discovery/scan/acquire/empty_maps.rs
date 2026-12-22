//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Empty initial maps classification.
use super::*;

/// How a successfully read but empty initial maps snapshot classifies.
/// Only a positively identified kernel thread is verified absence;
/// everything unproven keeps the refusal.
pub(crate) enum EmptyMapsClass {
    KernelThread,
    Refuse,
}

/// Classify an initial maps snapshot that read successfully but carried no
/// mappings.
///
/// A kernel thread has no user address space, so its `/proc/<pid>/maps`
/// always reads 0 bytes — verified absence (it can never call a
/// provider), not a refusal. Identification is positive only: the
/// `PF_KTHREAD` flag in `/proc/<pid>/stat` field 9, read under the same
/// pidfd/start-time generation pin as the maps read, so a recycled pid
/// can never be misclassified. A lost generation, or empty maps with no
/// kernel-thread flag and no executable (a zombie or an exiting process),
/// follows the exited path ([`exited_before_discovery`]): an error the
/// engine proves or keeps as loss, never an admitted scanned-absent view
/// and never a public refusal skip. Empty maps with an executable, an
/// unreadable or malformed stat, a stat from another generation, or any
/// other error keeps the refusal (fail closed).
pub(crate) fn classify_empty_maps_snapshot(
    view: &ProcessView,
    io: &mut impl ScanIo,
) -> Result<EmptyMapsClass, String> {
    let stat = match view.run_while_same(|| io.stat_text(view)) {
        Err(_) => return Err(exited_before_discovery(view.pid())),
        Ok(Err(_)) => return Ok(EmptyMapsClass::Refuse),
        Ok(Ok(stat)) => stat,
    };
    let flags = match scopekit_procfs::stat::stat_flags_from_stat_text(&stat) {
        Some(flags) => flags,
        None => return Ok(EmptyMapsClass::Refuse),
    };
    // Byte-level generation binding: the stat line must describe the
    // view's own pinned generation. Flags from a recycled pid — however
    // kernel-thread-shaped — refuse instead of classifying.
    let bound = scopekit_procfs::stat::start_time_from_stat(&stat)
        .is_ok_and(|start| Some(start) == view.start_time());
    if !bound {
        return Ok(EmptyMapsClass::Refuse);
    }
    if flags & scopekit_procfs::stat::PF_KTHREAD != 0 {
        return Ok(EmptyMapsClass::KernelThread);
    }
    // Not a kernel thread: only a missing executable (zombie/exiting)
    // follows the exited path; a live executable keeps the refusal.
    match view.run_while_same(|| io.exe_target(view)) {
        Err(_) => Err(exited_before_discovery(view.pid())),
        Ok(Err(error)) if error.kind() == std::io::ErrorKind::NotFound => {
            Err(exited_before_discovery(view.pid()))
        }
        Ok(_) => Ok(EmptyMapsClass::Refuse),
    }
}
