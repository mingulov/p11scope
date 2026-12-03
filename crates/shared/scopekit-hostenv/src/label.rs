//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//!
//! The observer's own security label: the AppArmor profile token in the
//! attr files, and whether it is the unconfined label.
//!
//! Ported from the label-read half of `src/process_access.rs` at base
//! `85a4fb307`. The label is the observer's own; no target fields are
//! read here, so the privacy allowlist is untouched. The confinement
//! sampling, verdicts, doctor rows and message text stay in the
//! application; see `CALLERS.md`.

/// The profile name in one attr file's text, if it names an AppArmor label:
/// the first token (`docker-default (enforce)` reads `docker-default`).
/// `None` for empty text and for non-AppArmor LSM text (an SELinux context
/// carries `:`; AppArmor profile names never do).
pub fn parse_label(text: &str) -> Option<String> {
    let token = text.split_whitespace().next()?;
    // An SELinux context (`unconfined_u:...`) is not an AppArmor label:
    // AppArmor profile names never carry `:`.
    if token.contains(':') {
        return None;
    }
    Some(token.to_string())
}

/// Whether `label` is the unconfined label.
pub fn is_unconfined(label: &str) -> bool {
    label == "unconfined"
}

/// The observer's own AppArmor label, if it has one: the AppArmor attr file
/// first, the generic LSM attr file behind it.
pub fn own_label() -> Option<String> {
    let text = std::fs::read_to_string("/proc/self/attr/apparmor/current")
        .or_else(|_| std::fs::read_to_string("/proc/self/attr/current"))
        .ok()?;
    parse_label(&text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn label_parse_reads_the_profile_token() {
        assert_eq!(
            parse_label("docker-default (enforce)\n"),
            Some("docker-default".to_string())
        );
        assert_eq!(
            parse_label("p11scope-observer (enforce)"),
            Some("p11scope-observer".to_string())
        );
        assert_eq!(parse_label("unconfined\n"), Some("unconfined".to_string()));
        // Leading whitespace and tabs split the same way.
        assert_eq!(
            parse_label("  docker-default\t(enforce)"),
            Some("docker-default".to_string())
        );
    }

    #[test]
    fn label_parse_rejects_empty_and_foreign_lsm_text() {
        assert_eq!(parse_label(""), None);
        assert_eq!(parse_label("   \n"), None);
        assert_eq!(parse_label("\t\n "), None);
        // An SELinux context is not an AppArmor label: never assess it.
        assert_eq!(
            parse_label("unconfined_u:unconfined_r:unconfined_t:s0"),
            None
        );
        // A colon anywhere in the first token disqualifies it, even when
        // the rest looks like a profile name.
        assert_eq!(parse_label("docker-default:foo (enforce)"), None);
        // Only the first token counts: a colon later is fine.
        assert_eq!(
            parse_label("docker-default note:with:colons"),
            Some("docker-default".to_string())
        );
    }

    #[test]
    fn unconfined_matches_only_the_unconfined_label() {
        assert!(is_unconfined("unconfined"));
        assert!(!is_unconfined("docker-default"));
        assert!(!is_unconfined("unconfined-docker"));
        assert!(!is_unconfined("Unconfined"));
        assert!(!is_unconfined(""));
        assert!(!is_unconfined("unconfined\n"));
    }

    #[test]
    fn live_own_label_matches_the_attr_files() {
        let direct = std::fs::read_to_string("/proc/self/attr/apparmor/current")
            .or_else(|_| std::fs::read_to_string("/proc/self/attr/current"))
            .ok()
            .and_then(|text| parse_label(&text));
        assert_eq!(own_label(), direct);
    }
}
