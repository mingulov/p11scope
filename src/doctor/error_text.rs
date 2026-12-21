//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/doctor.rs

use super::*;

/// Decodes the bits this slice cares about from a raw `CapEff` mask,
/// alphabetically — a pure function so capability decoding is testable
/// without reading the real `/proc/self/status`.
pub(super) fn decode_caps(mask: u64) -> Vec<&'static str> {
    let mut names: Vec<&'static str> = CAP_BITS
        .iter()
        .filter(|(bit, _)| mask & (1u64 << bit) != 0)
        .map(|(_, name)| *name)
        .collect();
    names.sort_unstable();
    names
}

pub(super) fn read_cap_eff() -> Result<u64, String> {
    if let Some(mask) = crate::caps::invoking_effective() {
        return Ok(mask);
    }
    let content = std::fs::read_to_string("/proc/self/status")
        .map_err(|e| format!("/proc/self/status: {e}"))?;
    use scopekit_procfs::status::CapEffError;
    scopekit_procfs::status::status_cap_eff_detailed(&content).map_err(|error| match error {
        CapEffError::Missing => "/proc/self/status: no CapEff line".to_string(),
        CapEffError::Invalid { field, error } => format!("CapEff {field:?}: {error}"),
    })
}

pub(super) fn raw_errno(mut error: &(dyn std::error::Error + 'static)) -> Option<i32> {
    loop {
        if let Some(error) = error.downcast_ref::<std::io::Error>()
            && error.raw_os_error().is_some()
        {
            return error.raw_os_error();
        }
        error = error.source()?;
    }
}

pub(super) fn bounded_error_detail(error: &(dyn std::error::Error + 'static)) -> String {
    bounded_error_text(&error.to_string())
}

pub(super) fn bounded_error_text(message: &str) -> String {
    const MAX_BYTES: usize = 512;
    let escaped = crate::render::escape_controls(message);
    if escaped.len() <= MAX_BYTES {
        return escaped.into_owned();
    }
    let mut end = MAX_BYTES;
    while !escaped.is_char_boundary(end) {
        end -= 1;
    }
    escaped[..end].to_string()
}

/// Pushes a chain fragment unless its text is already present: wrappers
/// such as aya's `map error: {0}` repeat their source's Display, and
/// joining the whole chain would print it twice. Only verbatim-present
/// text is skipped, so no information is lost.
pub(super) fn push_chain_fragment(context: &mut Vec<String>, fragment: String) {
    if fragment.is_empty() || context.join(": ").ends_with(&fragment) {
        return;
    }
    context.push(fragment);
}

pub(super) fn format_preflight_error(mut error: &(dyn std::error::Error + 'static)) -> String {
    let mut context = Vec::new();
    let detail = loop {
        if let Some(
            program @ ProgramError::LoadError {
                verifier_log,
                io_error,
                ..
            },
        ) = error.downcast_ref::<ProgramError>()
        {
            // Never format LoadError itself: its Display includes the complete
            // verifier log. Keep the independently bounded excerpt instead,
            // naming a budget refusal for what it is — and, for any other
            // refusal, the errno the log alone does not name.
            let prefix = match crate::attach::verifier_budget_refusal_errno_name(program) {
                // ENOSPC proves only that the verifier log filled during a
                // very long check, not what the verifier concluded.
                Some("ENOSPC") => "verifier log filled during a very long check (ENOSPC); \
                 usually the complexity limit; "
                    .to_string(),
                Some(errno_name) => {
                    format!("verifier budget refused the program ({errno_name}); ")
                }
                None => {
                    let errno_text = match io_error.raw_os_error() {
                        Some(errno) => match crate::attach::load_refusal_errno_name(errno) {
                            Some(name) => format!("{name} (os error {errno})"),
                            None => format!("os error {errno}"),
                        },
                        None => "unknown errno".to_string(),
                    };
                    format!("BPF_PROG_LOAD failed with {errno_text}; ")
                }
            };
            let budget = 4096usize.saturating_sub(prefix.len());
            let excerpt =
                bounded_verifier_diagnostic_with_budget(&verifier_log.to_string(), budget);
            break format!("{prefix}{excerpt}");
        }
        let Some(source) = error.source() else {
            break format_operation_error(error);
        };
        push_chain_fragment(&mut context, bounded_error_detail(error));
        error = source;
    };
    if context.is_empty() {
        detail
    } else {
        // Bound the whole stage prefix as well as each individual fragment.
        // The errno or verifier excerpt retains its own budget and cannot be
        // crowded out by a long outer context.
        let stages = context.join(": ");
        if stages.ends_with(&detail) {
            bounded_error_text(&stages)
        } else {
            format!("{}: {detail}", bounded_error_text(&stages))
        }
    }
}

pub(super) fn format_operation_error_with(
    error: &(dyn std::error::Error + 'static),
    seccomp_mode: Option<u32>,
    controlled_seccomp_denial: bool,
    missing_required_capability: bool,
) -> String {
    let origin = classify_eperm_origin(EpermEvidence {
        errno: raw_errno(error),
        seccomp_mode,
        controlled_seccomp_denial,
        missing_required_capability,
    });
    let label = match origin {
        EpermOrigin::Unknown => "",
        EpermOrigin::Seccomp => " (origin: controlled seccomp denial)",
        EpermOrigin::Capability => " (origin: missing required capability)",
    };
    format!("{}{label}", bounded_error_detail(error))
}

pub(super) fn format_operation_error(error: &(dyn std::error::Error + 'static)) -> String {
    format_operation_error_with(error, None, false, false)
}
