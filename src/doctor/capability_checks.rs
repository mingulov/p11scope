//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/doctor.rs

use super::*;

/// The object-capture row's by-design detail in P0 (stub) builds.
pub(super) const OBJECT_CAPTURE_P0: &str = "not enabled in this P0 build";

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

/// The live mask with the kernel's `CAP_SYS_ADMIN` equivalences
/// applied: the kernel accepts `CAP_SYS_ADMIN` for BPF load and attach
/// (`bpf_capable`), perf (`perfmon_capable`) and
/// `/proc/<pid>/map_files` reads (`checkpoint_restore_ns_capable`),
/// so an effective `CAP_SYS_ADMIN` covers `CAP_BPF`, `CAP_PERFMON`
/// and `CAP_CHECKPOINT_RESTORE`, and doctor must not list them as
/// missing. (`src/caps.rs` is lane-owned; the cover lives here,
/// beside its only consumers.)
///
/// The cover applies only where held capabilities count for BPF: in
/// a proven child user namespace (`Some(false)`) the kernel ignores
/// them (`security/commoncap.c`), so the mask passes through
/// uncovered and no row may read "sufficient" next to the failed
/// user-namespace row. Pure over the proven cause, like
/// [`crate::caps::lacking_note`], so twins stay off the live namespace.
pub(super) fn live_mask_with_admin_cover(mask: u64, init_user_ns: Option<bool>) -> u64 {
    use crate::caps::{CAP_BPF_BIT, CAP_CHECKPOINT_RESTORE_BIT, CAP_PERFMON_BIT};
    if init_user_ns == Some(false) || mask & (1u64 << CAP_SYS_ADMIN_BIT) == 0 {
        return mask;
    }
    mask | (1u64 << CAP_BPF_BIT) | (1u64 << CAP_PERFMON_BIT) | (1u64 << CAP_CHECKPOINT_RESTORE_BIT)
}

/// Whether `CAP_SYS_ADMIN` covers anything in `mask`: held, with at
/// least one of the three covered capabilities absent. A set holding
/// all three explicitly needs no sufficiency note. Never in a proven
/// child user namespace: nothing held there covers a live capability
/// (see [`live_mask_with_admin_cover`]).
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

/// The recipe row for one mask read: the exact one-line `setcap`
/// command, warning with the missing names while the minimal live set
/// is incomplete. A read failure reports the failure, like the
/// capabilities row. The `CAP_SYS_ADMIN` cover follows
/// [`live_mask_with_admin_cover`]: it applies only in the initial
/// user namespace.
pub(super) fn setcap_status(
    read: Result<u64, String>,
    binary: &str,
    init_user_ns: Option<bool>,
) -> Status {
    match read {
        Ok(mask) => {
            let recipe = crate::caps::setcap_command(binary);
            let missing =
                crate::caps::missing_for_live(live_mask_with_admin_cover(mask, init_user_ns));
            if missing.is_empty() {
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
    let read = read_cap_eff();
    let init_user_ns = crate::userns::in_init_user_ns();
    let status = if running_in_container() {
        container_flags_status(read, init_user_ns)
    } else {
        setcap_status(read, &crate::caps::current_binary(), init_user_ns)
    };
    Check {
        name: MINIMAL_SETCAP_ROW.to_string(),
        status,
    }
}

/// Whether the observer runs inside a container: `P11SCOPE_IMAGE=1`
/// in the image environment (set by both observer Dockerfiles), with
/// `/.dockerenv` (Docker) and `/run/.containerenv` (Podman) as the
/// fallbacks for hand-rolled containers. Pure over the three signals
/// for tests; the probe reads the live values.
pub(super) fn in_container(
    image_env: Option<&str>,
    dockerenv_present: bool,
    containerenv_present: bool,
) -> bool {
    image_env == Some("1") || dockerenv_present || containerenv_present
}

pub(super) fn running_in_container() -> bool {
    in_container(
        crate::env_switches::var("P11SCOPE_IMAGE").ok().as_deref(),
        std::path::Path::new("/.dockerenv").exists(),
        std::path::Path::new("/run/.containerenv").exists(),
    )
}

/// The container grant recipe: the exact `docker run` flags granting
/// the minimal live set (see `deploy/README.md`). A container has no
/// setcap-able host binary, so doctor never suggests `setcap` here —
/// it names these flags instead.
pub(super) const CONTAINER_FLAGS: &str = "--cap-drop ALL --cap-add BPF --cap-add PERFMON --cap-add CHECKPOINT_RESTORE --cap-add SYS_PTRACE --cap-add DAC_READ_SEARCH";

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
            let missing =
                crate::caps::missing_for_live(live_mask_with_admin_cover(mask, init_user_ns));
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
/// [`live_mask_with_admin_cover`]), so a covered set reads sufficient
/// with the narrower-set note instead of warning. In a proven child
/// user namespace the cover is off: the row lists what is held
/// without claiming sufficiency.
pub(super) fn capabilities_status(read: Result<u64, String>, init_user_ns: Option<bool>) -> Status {
    match read {
        Ok(mask) => {
            let names = decode_caps(mask);
            let missing =
                crate::caps::missing_for_live(live_mask_with_admin_cover(mask, init_user_ns));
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
