//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/scan/bracket.rs
//!
//! Closing generation work and module hints.

use super::*;

/// Units one closing generation probe can need: on the fallback pin the
/// `/proc/<pid>/stat` open, its close, a record read and the end-of-file
/// read, then a pid probe after a failed read (a pidfd poll needs one).
pub(in crate::discovery::scan) const CLOSING_GENERATION_UNITS: u64 = 5;

/// The closing bracket's generation check, bought before the scan's own
/// work: [`CLOSING_GENERATION_UNITS`] admitted units reserved when the
/// view's scan starts, spent by at most one metered probe whose verdict
/// the keep, staging and retirement decisions of a failed bracket share
/// (a stopped pass admits nothing new, yet staging a starved bracket
/// needs the live pin). A probe that runs out of reserved units, fails
/// or proves nothing is [`GenerationProof::Unknown`]: it neither keeps,
/// stages nor retires, so the carried cursor stays as it was.
pub(in crate::discovery::scan) struct ClosingGeneration {
    pub(in crate::discovery::scan) units: u64,
    pub(in crate::discovery::scan) verdict: Option<GenerationProof>,
}

impl ClosingGeneration {
    /// Reserve the probe's units; `None` when the pass refuses them (the
    /// view then stops before acquiring its memory).
    pub(in crate::discovery::scan) fn reserve(budget: &mut CaptureWorkBudget) -> Option<Self> {
        for _ in 0..CLOSING_GENERATION_UNITS {
            if !budget.admit_resume_syscall() {
                return None;
            }
        }
        Some(Self {
            units: CLOSING_GENERATION_UNITS,
            verdict: None,
        })
    }

    pub(in crate::discovery::scan) fn verdict(
        &mut self,
        probe: impl FnOnce(&mut dyn FnMut() -> bool) -> Option<GenerationProof>,
    ) -> GenerationProof {
        if let Some(verdict) = self.verdict {
            return verdict;
        }
        let units = &mut self.units;
        let verdict = probe(&mut || {
            if *units == 0 {
                return false;
            }
            *units -= 1;
            true
        })
        .unwrap_or(GenerationProof::Unknown);
        self.verdict = Some(verdict);
        verdict
    }
}

/// The view's executable image for a resumable cursor key, read inside
/// a generation bracket of metered calls: a generation probe, one
/// bounded `/proc/<pid>/exe` readlink, and a second probe, each issuing
/// only admitted native calls. Only a bracket whose probes both prove
/// the original process current and whose link reads whole yields a
/// key, `Some(Some(image))`. `None` gives the object no cursor key this
/// pass, so its carried cursor is neither used nor retired: a refused
/// admission, a probe that proved a change or proved nothing, or a
/// failed (`ENOENT` included) or possibly truncated link.
pub(in crate::discovery::scan) fn resume_view_exec(
    budget: &mut CaptureWorkBudget,
    mut generation: impl FnMut(&mut dyn FnMut() -> bool) -> Option<GenerationProof>,
    read: impl FnOnce(&mut dyn FnMut() -> bool) -> Option<LinkRead>,
) -> Option<Option<Vec<u8>>> {
    let mut admit = || budget.admit_resume_syscall();
    if generation(&mut admit)? != GenerationProof::Current {
        return None;
    }
    let image = match read(&mut admit)? {
        LinkRead::Target(image) => Some(image),
        LinkRead::Unknown => return None,
    };
    if generation(&mut admit)? != GenerationProof::Current {
        return None;
    }
    Some(image)
}

/// Attribute `--module` hints to one opened file: the first matched
/// hint the alias gate accepts, whether any attributed, and the
/// carried refusal. Corroborates an inode-only match before attributing
/// the object to the hint; each accepted inode candidate confirms its
/// hint (path gates are free, so only inode candidates repeat their
/// hint open — the helper above stops at the first acceptance).
pub(in crate::discovery::scan) fn attribute_module_hint(
    matched: &[(usize, HintMatch)],
    hints: &[PathBuf],
    file: &File,
    hint_matched: &mut [bool],
) -> (Option<PathBuf>, bool, Option<String>) {
    let (named_hint, refusal) = first_attributable_hint(matched, hints, file);
    let attributable = named_hint.is_some();
    if attributable {
        for (index, kind) in matched {
            if *kind == HintMatch::Inode && hint_gate(*kind, &hints[*index], file).is_ok() {
                hint_matched[*index] = true;
            }
        }
    }
    (named_hint, attributable, refusal)
}
