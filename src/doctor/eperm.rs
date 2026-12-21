//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/doctor.rs

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EpermOrigin {
    Unknown,
    Seccomp,
    Capability,
}

#[derive(Debug, Clone, Copy)]
pub struct EpermEvidence {
    pub errno: Option<i32>,
    pub seccomp_mode: Option<u32>,
    pub controlled_seccomp_denial: bool,
    pub missing_required_capability: bool,
}

pub fn classify_eperm_origin(evidence: EpermEvidence) -> EpermOrigin {
    let _diagnostic_context_only = evidence.seccomp_mode;
    if evidence.errno != Some(libc::EPERM) {
        return EpermOrigin::Unknown;
    }
    match (
        evidence.controlled_seccomp_denial,
        evidence.missing_required_capability,
    ) {
        (true, false) => EpermOrigin::Seccomp,
        (false, true) => EpermOrigin::Capability,
        _ => EpermOrigin::Unknown,
    }
}

#[cfg(test)]
pub(super) fn bounded_verifier_diagnostic(verifier_text: &str) -> String {
    const MAX_BYTES: usize = 4096;
    bounded_verifier_diagnostic_with_budget(verifier_text, MAX_BYTES)
}

/// The verifier excerpt within a caller-supplied byte budget: the errno
/// or refusal prefix keeps its own text while the excerpt shrinks, so the
/// whole diagnostic stays within 4096 bytes however the refusal is named.
pub(super) fn bounded_verifier_diagnostic_with_budget(
    verifier_text: &str,
    max_bytes: usize,
) -> String {
    const PREFIX: &str = "verifier: ";
    const MIDDLE_OMITTED: &str = " [middle omitted] ";

    let escaped = crate::render::escape_controls(verifier_text);
    if escaped.is_empty() {
        return "verifier rejected the embedded program".to_string();
    }
    if PREFIX.len() + escaped.len() <= max_bytes {
        return format!("{PREFIX}{escaped}");
    }
    let excerpt_bytes = max_bytes.saturating_sub(PREFIX.len() + MIDDLE_OMITTED.len());
    let mut head_end = excerpt_bytes / 4;
    while !escaped.is_char_boundary(head_end) {
        head_end -= 1;
    }
    let tail_bytes = excerpt_bytes - head_end;
    let mut tail_start = escaped.len() - tail_bytes;
    while !escaped.is_char_boundary(tail_start) {
        tail_start += 1;
    }
    format!(
        "{PREFIX}{}{MIDDLE_OMITTED}{}",
        &escaped[..head_end],
        &escaped[tail_start..]
    )
}

pub(super) const CAP_SYS_PTRACE_BIT: u32 = 19;
pub(super) const CAP_SYS_ADMIN_BIT: u32 = 21;
