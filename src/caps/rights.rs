//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Our own rights and what to advise when one is missing: the one answer
//! every command gives. The same missing right reads the same in doctor, a
//! scan, an inventory and a capture, and the advice fits the place we run
//! in (a child user namespace, a container, a root process that was
//! started with less, an ordinary user).

use super::*;

/// The `docker run` flags granting the minimal live set, and `CAP_LEASE`, which
/// takes the hooks out of a library before it is written (see `deploy/README.md`).
pub(crate) const CONTAINER_FLAGS: &str = "--cap-drop ALL --cap-add BPF --cap-add PERFMON --cap-add CHECKPOINT_RESTORE --cap-add SYS_PTRACE --cap-add DAC_READ_SEARCH --cap-add LEASE";

/// The effective mask with the kernel's `CAP_SYS_ADMIN` equivalences: it
/// is accepted for BPF load and attach, perf and `/proc/<pid>/map_files`,
/// so it covers `CAP_BPF`, `CAP_PERFMON` and `CAP_CHECKPOINT_RESTORE`. It
/// covers nothing in a proven child user namespace, where the kernel
/// ignores what is held there, and never the two process-read
/// capabilities.
pub(crate) fn with_admin_cover(mask: u64, init_user_ns: Option<bool>) -> u64 {
    if init_user_ns == Some(false) || mask & (1u64 << CAP_SYS_ADMIN_BIT) == 0 {
        return mask;
    }
    mask | (1u64 << CAP_BPF_BIT) | (1u64 << CAP_PERFMON_BIT) | (1u64 << CAP_CHECKPOINT_RESTORE_BIT)
}

/// Whether the observer runs inside a container: `P11SCOPE_IMAGE=1` in the
/// image environment (set by both observer Dockerfiles), with
/// `/.dockerenv` (Docker) and `/run/.containerenv` (Podman) as the
/// fallbacks for hand-rolled containers.
pub(crate) fn in_container(
    image_env: Option<&str>,
    dockerenv_present: bool,
    containerenv_present: bool,
) -> bool {
    image_env == Some("1") || dockerenv_present || containerenv_present
}

pub(crate) fn running_in_container() -> bool {
    in_container(
        crate::env_switches::var("P11SCOPE_IMAGE").ok().as_deref(),
        std::path::Path::new("/.dockerenv").exists(),
        std::path::Path::new("/run/.containerenv").exists(),
    )
}

/// What this process holds and where it runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Rights {
    /// Effective capabilities; `None` when they could not be read, which
    /// is never the same as holding none.
    pub effective: Option<u64>,
    /// `None` when `/proc/self/ns/user` could not be judged.
    pub init_user_ns: Option<bool>,
    pub euid_root: bool,
    pub container: bool,
}

impl Rights {
    pub(crate) fn current() -> Self {
        Self {
            effective: invoking_effective().or_else(read_effective),
            init_user_ns: crate::userns::in_init_user_ns(),
            // SAFETY: geteuid has no preconditions and cannot fail.
            euid_root: unsafe { libc::geteuid() } == 0,
            container: running_in_container(),
        }
    }

    pub(crate) fn child_user_ns(&self) -> bool {
        self.init_user_ns == Some(false)
    }

    /// Which of `bits` are missing; `None` when the rights are unknown.
    pub(crate) fn missing(&self, bits: &[u32]) -> Option<Vec<&'static KnownCap>> {
        self.effective
            .map(|mask| missing_in(with_admin_cover(mask, self.init_user_ns), bits))
    }

    /// How to get a capability that is missing here, as one sentence
    /// without its final period.
    pub(crate) fn advice(&self, binary: &str) -> String {
        if self.child_user_ns() {
            // No grant made inside that namespace counts.
            let step = crate::userns::NEXT_STEP;
            format!("R{}", &step[1..])
        } else if self.container {
            format!("Run the container with {CONTAINER_FLAGS}")
        } else if self.euid_root {
            // A file capability cannot give a root process more than its
            // starter left it.
            "Give them to the service or pod that starts p11scope, which removed them".to_string()
        } else {
            format!("Grant the minimal set: {}", setcap_command(binary))
        }
    }

    /// The clause for a refusal gated by `missing`: each capability with
    /// what it enables, then the advice.
    pub(crate) fn lacking(&self, missing: &[&KnownCap], binary: &str) -> String {
        let needs: Vec<String> = missing.iter().map(|cap| needs_line(cap)).collect();
        format!("{}. {}", needs.join("; "), self.advice(binary))
    }

    /// What to do after a refused read of another process, for the command
    /// line `command` (`inspect --pid 7`). Capabilities are enough for it,
    /// so root is offered only beside them.
    pub(crate) fn read_fix(&self, binary: &str, command: &str) -> String {
        if self.child_user_ns() {
            return self.advice(binary);
        }
        let Some(missing) = self.missing(&TARGET_READ_BITS) else {
            return "Our capabilities could not be read; it needs CAP_SYS_PTRACE and \
                    CAP_DAC_READ_SEARCH"
                .to_string();
        };
        if missing.is_empty() {
            return "CAP_SYS_PTRACE and CAP_DAC_READ_SEARCH are held, so something else refuses \
                    it, such as a security policy or a container boundary"
                .to_string();
        }
        let grant = format!("Reading it {}", self.lacking(&missing, binary));
        if self.container || self.euid_root {
            grant
        } else {
            format!("{grant}, or run `sudo p11scope {command}`")
        }
    }
}
