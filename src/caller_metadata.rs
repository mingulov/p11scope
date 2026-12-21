//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Bounded, private parsing of cgroup-v2 membership paths into display-only hints.
//!
//! This module performs no I/O. The input path is borrowed only for the duration
//! of parsing and is never copied into the returned value.

#[cfg(test)]
pub(crate) mod acquisition;
pub(crate) mod consumer;
pub(crate) mod presentation;
pub(crate) mod runtime;

pub use scopekit_cgroup::membership::{
    CgroupMembership, ContainerId, HintSource, MAX_CGROUP_BYTES, ParseReason, ParseStatus, PodUid,
    RuntimeHint, parse_cgroup_membership,
};
#[cfg(test)]
use scopekit_cgroup::membership::{MAX_CGROUP_ROWS, MAX_COMPONENT_BYTES, MAX_PATH_COMPONENTS};
use scopekit_cgroup::membership::{parse_container_id, shared_container_index, validate_path};

/// Unit suffixes `cg_path_get_unit` accepts. `.slice` names the
/// skipped leading slices and is never a unit itself.
const SYSTEMD_UNIT_SUFFIXES: &[&str] = &[
    ".service",
    ".scope",
    ".socket",
    ".timer",
    ".target",
    ".path",
    ".mount",
    ".automount",
    ".swap",
    ".device",
];

/// The unified (`0:`) cgroup path in a `/proc/<pid>/cgroup` text, with
/// systemd's `cg_pid_get_path` rules: the `0:` line alone (no v1
/// fallback), a ` (deleted)` suffix truncated (a zombie), and a `/../`
/// prefix refused (outside the cgroup namespace). Over-long input is
/// refused under the shared bound; anything else fails closed to no
/// path.
fn unified_cgroup_path(cgroup: &str) -> Option<&str> {
    if cgroup.len() > MAX_CGROUP_BYTES {
        return None;
    }
    for line in cgroup.lines() {
        let Some(remainder) = line.strip_prefix("0:") else {
            continue;
        };
        let Some((_, path)) = remainder.split_once(':') else {
            continue;
        };
        let path = path.strip_suffix(" (deleted)").unwrap_or(path);
        if path.starts_with("/../") {
            return None;
        }
        return Some(path);
    }
    None
}

/// systemd `cg_unescape`: a single leading `_` escapes
/// kernel-conflicting names; strip one, never more.
fn cg_unescape(name: &str) -> &str {
    name.strip_prefix('_').unwrap_or(name)
}

/// systemd `UNIT_NAME_MAX` (`unit-def.h`): a valid unit name is
/// shorter than 256 bytes. Path validation already caps components at
/// 255 bytes; the bound is restated so the walk matches systemd even
/// if the input bound ever moves.
const UNIT_NAME_MAX: usize = 256;

/// systemd `unit_name_is_valid` prefix charset (`unit-name.c`):
/// `VALID_CHARS` for slices (`PLAIN`), plus the `@` for units
/// (`PLAIN|INSTANCE`). Anything outside it — spaces, controls,
/// non-ASCII bytes — disqualifies the name.
fn unit_prefix_chars_valid(prefix: &str, allow_at: bool) -> bool {
    prefix.bytes().all(|byte| {
        byte.is_ascii_alphanumeric()
            || matches!(byte, b':' | b'-' | b'_' | b'.' | b'\\')
            || (allow_at && byte == b'@')
    })
}

/// Whether an unescaped component is a slice the unit walk skips:
/// systemd's `valid_slice_name` — the `.slice` suffix with a
/// non-empty `PLAIN` prefix (never an `@`: a `foo@bar.slice` ends
/// the walk instead of skipping past it).
fn is_slice_name(name: &str) -> bool {
    const SUFFIX: &str = ".slice";
    name.len() < UNIT_NAME_MAX
        && name.len() > SUFFIX.len()
        && name.ends_with(SUFFIX)
        && unit_prefix_chars_valid(&name[..name.len() - SUFFIX.len()], false)
}

/// Whether an unescaped component is a unit `cg_path_get_unit`
/// returns: systemd's `skip_unit` — a known non-slice suffix with a
/// non-empty `PLAIN|INSTANCE` prefix. A leading `@` never qualifies,
/// and neither does a template (`foo@.service`): past the first `@`
/// the instance must be non-empty.
fn is_unit_name(name: &str) -> bool {
    if name.len() >= UNIT_NAME_MAX || name.starts_with('@') {
        return false;
    }
    SYSTEMD_UNIT_SUFFIXES.iter().any(|suffix| {
        name.len() > suffix.len() && name.ends_with(suffix) && {
            let prefix = &name[..name.len() - suffix.len()];
            unit_prefix_chars_valid(prefix, true)
                && prefix.find('@').is_none_or(|at| prefix.len() > at + 1)
        }
    })
}

/// systemd `cg_path_get_unit` over `validate_path` components: skip
/// leading slices, return the first unit. A first non-slice component
/// that is no valid unit ends the walk with nothing — deeper names
/// (which a delegated subtree owner can choose) never qualify.
/// Non-UTF-8 components fail closed to no unit.
fn unit_from_components(components: &[&[u8]]) -> Option<String> {
    for component in components {
        let name = cg_unescape(std::str::from_utf8(component).ok()?);
        if is_slice_name(name) {
            continue;
        }
        return is_unit_name(name).then(|| name.to_string());
    }
    None
}

/// Whether a raw component (never unescaped, per systemd) names a user
/// manager service: `user@<uid>.service` with a numeric uid.
fn is_user_manager_service(component: &[u8]) -> bool {
    component
        .strip_prefix(b"user@")
        .and_then(|rest| rest.strip_suffix(b".service"))
        .is_some_and(|uid| !uid.is_empty() && uid.iter().all(u8::is_ascii_digit))
}

/// The systemd unit for a `/proc/<pid>/cgroup` text, the way
/// `sd_pid_get_unit` derives it without a libsystemd link: the `0:`
/// line's path over `validate_path` components, leading slices
/// skipped, first unit taken. Only when `user@<uid>.service` is the
/// first non-slice component (systemd's anchored `skip_user_prefix`)
/// does the `sd_pid_get_user_unit` rule apply instead: the first
/// unit after the user manager, or nothing. A mid-path occurrence
/// sits in a delegated subtree its owner chose, so the system
/// first-unit rule applies there instead. Only the unit name is kept
/// — full paths are never retained or published.
pub(crate) fn systemd_unit_from_cgroup_text(cgroup: &str) -> Option<String> {
    let path = unified_cgroup_path(cgroup)?;
    let components = validate_path(path.as_bytes()).ok()?;
    let mut rest = components.as_slice();
    while let [first, tail @ ..] = rest {
        let name = cg_unescape(std::str::from_utf8(first).ok()?);
        if !is_slice_name(name) {
            break;
        }
        rest = tail;
    }
    if let [manager, tail @ ..] = rest
        && is_user_manager_service(manager)
    {
        return unit_from_components(tail);
    }
    unit_from_components(&components)
}

/// Whether a `/proc/<pid>/cgroup` text places the pid in the systemd
/// user manager itself: the `0:` path ends in
/// `user@<uid>.service/init.scope`.
pub(crate) fn is_user_manager_cgroup_text(cgroup: &str) -> bool {
    let Some(path) = unified_cgroup_path(cgroup) else {
        return false;
    };
    let Ok(components) = validate_path(path.as_bytes()) else {
        return false;
    };
    matches!(components.as_slice(), [.., manager, scope]
        if is_user_manager_service(manager) && *scope == b"init.scope")
}

/// Plain workload label for a cgroup path relative to the cgroup2 root
/// (what [`crate::scope::label`] returns): `pod <uid> / container <id>`
/// for Kubernetes pods, `container <id> (<runtime>)` for lone
/// docker/podman/containerd/cri-o containers, the systemd unit for unit
/// paths, and the raw path verbatim for unknown shapes. Path-only: no
/// API calls, no I/O. A lexical hint, never orchestrator proof.
pub(crate) fn workload_label_for_cgroup_path(path: &str) -> String {
    // Fail closed to raw on control bytes: a newline or carriage
    // return would re-split the synthetic membership line below into
    // a unit reading of a path prefix.
    if path.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return path.to_string();
    }
    // The exact docker/Kubernetes grammars, over the relative path as
    // the `0::/` membership line the label resolver walked.
    let membership = parse_cgroup_membership(format!("0::/{path}\n").as_bytes());
    // Podman/libpod grammar, local to workload labels: the shared
    // membership parser leaves libpod unrecognized.
    let libpod = parse_libpod_container_id(path);
    if membership.status == ParseStatus::Recognized {
        // Mixed-runtime nesting (a docker scope around a libpod scope,
        // or the reverse): the innermost container wins by path
        // position, whichever grammar recognized it.
        if let (Some((libpod_id, libpod_at)), Some(shared)) = (libpod, membership.container) {
            match shared_container_index(path, shared) {
                Some(shared_at) if libpod_at > shared_at => {
                    return format!("container {} (podman)", libpod_id.as_str());
                }
                Some(_) => {}
                // No exact shared component to order against: fail
                // closed to the raw path rather than assert the outer
                // workload.
                None => return path.to_string(),
            }
        }
        if let (Some(pod), Some(container)) = (membership.pod, membership.container) {
            return format!(
                "pod {} / container {}",
                pod.uid.as_str(),
                container.id.as_str()
            );
        }
        if let Some(container) = membership.container {
            return format!(
                "container {} ({})",
                container.id.as_str(),
                presentation::runtime_label(container.runtime)
            );
        }
    }
    if let Some((id, _)) = libpod {
        return format!("container {} (podman)", id.as_str());
    }
    // systemd unit fallback: the first unit past leading slices, the
    // same `sd_pid_get_unit` rule the launcher chain publishes.
    if let Some(unit) = systemd_unit_from_relative_path(path) {
        return unit;
    }
    path.to_string()
}

/// Podman/libpod container id from a relative cgroup path: a
/// `libpod-<64hex>.scope` unit (systemd driver, with any trailing
/// sub-cgroup such as `/container`) or a bare `libpod-<64hex>`
/// component (cgroupfs driver), anywhere in the path. The innermost
/// match wins, mirroring the membership parser's container rule,
/// with its `/`-separated component index for mixed-runtime nesting
/// comparison. Local to workload labels; the shared membership parser
/// leaves libpod unrecognized.
fn parse_libpod_container_id(path: &str) -> Option<(ContainerId, usize)> {
    let mut found = None;
    for (index, component) in path.split('/').enumerate() {
        let Some(rest) = component.strip_prefix("libpod-") else {
            continue;
        };
        let id_bytes = rest.strip_suffix(".scope").unwrap_or(rest);
        if let Some(id) = parse_container_id(id_bytes.as_bytes()) {
            found = Some((id, index));
        }
    }
    found
}

/// [`systemd_unit_from_cgroup_text`] over a cgroup2-relative path: the
/// `0::/` membership line the label resolver walked.
fn systemd_unit_from_relative_path(path: &str) -> Option<String> {
    systemd_unit_from_cgroup_text(&format!("0::/{path}\n"))
}

#[cfg(test)]
mod tests;
