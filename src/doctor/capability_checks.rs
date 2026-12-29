//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/doctor.rs

use super::*;

/// The detail every by-design build-limit row carries: the row reads
/// `n/a` because this build cannot assess it on any host.
pub(super) const BUILD_LIMIT_NOT_IN_BUILD: &str = "not in this build";

/// Byte scope, identical on every host, read from the embedded object:
/// FULL bytes wire capture, P0 (stub) bytes warn by design (a
/// [`BUILD_LIMIT_ROWS`] member). A stale or mismatched object fails the
/// row with the same reason capture setup refuses with.
/// OD33/R-50: v0.5.0 reads attributes but reports key operations only
/// from 0.6.0, and the OK detail says so.
pub(super) fn object_capture_check() -> Check {
    match crate::attach::checked_embedded_flavor() {
        Err(error) => Check {
            name: "object-attribute capture".into(),
            status: Status::Fail(format!("{error:#}")),
        },
        Ok(flavor) if !flavor.stubbed => Check {
            name: "object-attribute capture".into(),
            status: Status::Ok(
                "enabled (read only; key operations are reported from 0.6.0)".into(),
            ),
        },
        Ok(_) => Check {
            name: "object-attribute capture".into(),
            status: Status::NotApplicable(BUILD_LIMIT_NOT_IN_BUILD.into()),
        },
    }
}

pub(super) fn capabilities_check() -> Check {
    Check {
        name: EFFECTIVE_CAPS_ROW.to_string(),
        status: capabilities_status(read_cap_eff(), crate::userns::in_init_user_ns()),
    }
}

/// The capabilities row's name, shared by the probe and the verdict
/// line's file-learning fragment below.
pub(super) const EFFECTIVE_CAPS_ROW: &str = "effective capabilities";

/// Whether `CAP_SYS_ADMIN` covers anything in `mask`: held, with at
/// least one of the three covered capabilities absent. A set holding
/// all three explicitly needs no sufficiency note. Never in a proven
/// child user namespace: nothing held there covers a live capability
/// (see [`crate::caps::with_admin_cover`]).
pub(super) fn admin_covers_live_caps(mask: u64, init_user_ns: Option<bool>) -> bool {
    use crate::caps::{CAP_BPF_BIT, CAP_CHECKPOINT_RESTORE_BIT, CAP_PERFMON_BIT};
    init_user_ns != Some(false)
        && mask & (1u64 << CAP_SYS_ADMIN_BIT) != 0
        && [CAP_BPF_BIT, CAP_PERFMON_BIT, CAP_CHECKPOINT_RESTORE_BIT]
            .iter()
            .any(|bit| mask & (1u64 << bit) == 0)
}

/// The confinement row: a Fail names the AppArmor label blocking process
/// reads and the fix, and gates the verdict like any requested lane.
pub(super) fn process_access_check() -> Check {
    crate::process_access::probe_check()
}

/// The one-line `setcap` recipe row; `next_line` reads its severity
/// back to point a deprived operator at the grant instead of root.
pub(super) const MINIMAL_SETCAP_ROW: &str = "minimal setcap";

/// Captures work without this one, so the minimal set leaves it out.
pub(super) const ADD_LEASE_NOTE: &str = "; add cap_lease to the list to protect programs when \
     somebody writes into a library file during a capture";

/// The recipe row for one mask read: the exact one-line `setcap`
/// command, warning with the missing names while the minimal live set
/// is incomplete. A read failure reports the failure, like the
/// capabilities row. The `CAP_SYS_ADMIN` cover follows
/// [`crate::caps::with_admin_cover`]: it applies only in the initial
/// user namespace.
pub(super) fn setcap_status(
    read: Result<u64, String>,
    binary: &str,
    init_user_ns: Option<bool>,
) -> Status {
    match read {
        Ok(mask) => {
            let recipe = crate::caps::setcap_command(binary);
            let missing = crate::caps::missing_for_live(with_admin_cover(mask, init_user_ns));
            if missing.is_empty() && mask & (1 << crate::caps::CAP_LEASE_BIT) == 0 {
                Status::Ok(format!("{recipe}{ADD_LEASE_NOTE}"))
            } else if missing.is_empty() {
                Status::Ok(recipe)
            } else {
                let names: Vec<&str> = missing.iter().map(|cap| cap.name).collect();
                Status::Warn(format!("missing {}: {recipe}", names.join(", ")))
            }
        }
        Err(e) => Status::Warn(e),
    }
}

pub(super) fn setcap_check() -> Check {
    Check {
        name: MINIMAL_SETCAP_ROW.to_string(),
        status: recipe_status(
            read_cap_eff(),
            &crate::caps::Rights::current(),
            &crate::caps::current_binary(),
        ),
    }
}

/// The recipe row for the place we run in: the docker flags in a
/// container, the advice where a `setcap` line cannot help, and the line
/// itself otherwise.
pub(super) fn recipe_status(
    read: Result<u64, String>,
    rights: &crate::caps::Rights,
    binary: &str,
) -> Status {
    if rights.container {
        return container_flags_status(read, rights.init_user_ns);
    }
    if let Ok(mask) = read
        && (rights.child_user_ns() || rights.euid_root)
    {
        let missing = crate::caps::missing_for_live(with_admin_cover(mask, rights.init_user_ns));
        if !missing.is_empty() {
            let names: Vec<&str> = missing.iter().map(|cap| cap.name).collect();
            return Status::Warn(format!(
                "missing {}. {}",
                names.join(", "),
                rights.advice(binary)
            ));
        }
    }
    setcap_status(read, binary, rights.init_user_ns)
}

/// The file grants `-o` into a host-owned mount needs on top of the
/// live set: the live flags alone cannot create or hand over files
/// there. Named by the container recipe row in both shapes.
pub(super) const CONTAINER_FILE_GRANTS_NOTE: &str = "; report files into a host-owned mount also need --cap-add DAC_OVERRIDE --cap-add CHOWN --cap-add FOWNER";

/// The recipe row inside a container: the same missing-set shape as
/// [`setcap_status`], with the docker flags as the remedy. The
/// `CAP_SYS_ADMIN` cover applies here too, in the initial user
/// namespace only. In a proven child user namespace no container
/// grant can fix capture (re-running the image keeps the child
/// namespace), so the row stays out of the way with the true remedy
/// instead of naming flags — the grant-advice suppression of
/// [`crate::caps::lacking_note`], as a row rather than silence.
pub(super) fn container_flags_status(
    read: Result<u64, String>,
    init_user_ns: Option<bool>,
) -> Status {
    match read {
        Ok(mask) => {
            if init_user_ns == Some(false) {
                return Status::NotApplicable(format!(
                    "no container grant helps in a child user namespace; {}",
                    crate::userns::NEXT_STEP
                ));
            }
            let missing = crate::caps::missing_for_live(with_admin_cover(mask, init_user_ns));
            if missing.is_empty() {
                Status::Ok(format!(
                    "the container flags grant the minimal set ({CONTAINER_FLAGS}){CONTAINER_FILE_GRANTS_NOTE}"
                ))
            } else {
                let names: Vec<&str> = missing.iter().map(|cap| cap.name).collect();
                Status::Warn(format!(
                    "missing {}: run the image with {CONTAINER_FLAGS}{CONTAINER_FILE_GRANTS_NOTE}",
                    names.join(", ")
                ))
            }
        }
        Err(e) => Status::Warn(e),
    }
}

/// The file-learning row: fanotify marks need `CAP_SYS_ADMIN`, which
/// the narrower five-capability set deliberately omits — so a
/// sufficient five-cap grant still leaves file learning unavailable.
/// Info, never a warning: with a sufficient set the verdict line
/// names it once (see [`verdict_line_with`]).
pub(super) const FILE_LEARNING_ROW: &str = "file learning";

/// The file-learning row's detail without `CAP_SYS_ADMIN`, shared by
/// the probe and the verdict line's fragment below.
pub(super) const FILE_LEARNING_NEEDS_ADMIN: &str = "needs CAP_SYS_ADMIN";

pub(super) fn file_learning_check() -> Check {
    Check {
        name: FILE_LEARNING_ROW.to_string(),
        status: file_learning_status(read_cap_eff(), crate::userns::in_init_user_ns()),
    }
}

/// The file-learning row for one mask read: held `CAP_SYS_ADMIN`
/// reads available, otherwise not applicable with the reason — info,
/// never a warning. "Available" applies only in the initial user
/// namespace: an admin bit held in a proven child namespace enables
/// no fanotify mark, so it must not read available next to the failed
/// user-namespace row. A read failure stays distinct like the
/// capabilities row's.
pub(super) fn file_learning_status(
    read: Result<u64, String>,
    init_user_ns: Option<bool>,
) -> Status {
    match read {
        Ok(mask) if mask & (1u64 << CAP_SYS_ADMIN_BIT) != 0 => {
            if init_user_ns == Some(false) {
                Status::NotApplicable("unavailable in a child user namespace".into())
            } else {
                Status::Ok("available".into())
            }
        }
        Ok(_) => Status::NotApplicable(FILE_LEARNING_NEEDS_ADMIN.into()),
        // The capabilities row already warns with the failure; this
        // row stays out of the way instead of warning twice.
        Err(e) => Status::NotApplicable(e),
    }
}

/// The capabilities row for one mask read: a read/parse failure is
/// reported, never coerced into "none" — an unmeasured mask must not read
/// the same as a genuinely empty one. Any mask missing minimal-live
/// capabilities warns with each one and what it enables; only the
/// complete set reads Ok. An effective `CAP_SYS_ADMIN` covers the BPF,
/// perf and checkpoint/restore members (see
/// [`crate::caps::with_admin_cover`]), so a covered set reads sufficient
/// with the narrower-set note instead of warning. In a proven child
/// user namespace the cover is off: the row lists what is held
/// without claiming sufficiency.
pub(super) fn capabilities_status(read: Result<u64, String>, init_user_ns: Option<bool>) -> Status {
    match read {
        Ok(mask) => {
            let names = decode_caps(mask);
            let missing = crate::caps::missing_for_live(with_admin_cover(mask, init_user_ns));
            if missing.is_empty() {
                let mut detail = names.join(" ");
                if admin_covers_live_caps(mask, init_user_ns) {
                    detail.push_str(
                        " (sufficient: CAP_SYS_ADMIN covers BPF, perf and checkpoint/restore; \
                         the narrower five-capability set also works)",
                    );
                }
                Status::Ok(detail)
            } else {
                let have = if names.is_empty() {
                    "none".to_string()
                } else {
                    names.join(" ")
                };
                let needs: Vec<String> = missing
                    .iter()
                    .map(|cap| crate::caps::needs_line(cap))
                    .collect();
                Status::Warn(format!("{have} - missing: {}", needs.join("; ")))
            }
        }
        Err(e) => Status::Warn(e),
    }
}
