//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/doctor.rs

use super::*;

/// The required uprobe-multi self-link row.
pub(super) const UPROBE_MULTI_ROW: &str = "uprobe-multi attach (own libc)";

/// Detail of every capture-object check that doctor skips on a host
/// without uprobe-multi. Live capture refuses there before loading any
/// capture program, so test-loading them would only cost verifier time
/// (minutes on 6.1) and could not change the verdict.
pub(super) const SKIPPED_WITHOUT_MULTI: &str =
    "skipped: this check loads capture programs, which need uprobe-multi";

/// Whether doctor test-loads the capture objects. A proven Multi host
/// loads them, and so does any refused probe except a known pre-Multi
/// kernel shape (V61-5): permission, resource and ENOSYS states fail
/// fast and keep their guidance, while only a kernel that itself lacks
/// Multi skips them; its uprobe-multi row still fails, so the verdict
/// stays "capture unavailable".
pub(super) fn capture_loads_assessed(host: crate::attach::MultiHostVerdict) -> bool {
    match host {
        Ok(_) => true,
        Err(refusal) => !refusal.is_premulti_kernel(),
    }
}

pub(super) fn skipped_without_multi(name: &str) -> Check {
    Check {
        name: name.into(),
        status: Status::NotApplicable(SKIPPED_WITHOUT_MULTI.into()),
    }
}

/// The `bpf_checks` rows on a host without uprobe-multi: the same rows,
/// with the capture-object loads skipped and the failing Multi row kept.
pub(super) fn premulti_bpf_checks(host: crate::attach::MultiHostVerdict) -> Vec<Check> {
    vec![
        skipped_without_multi("BPF map create"),
        skipped_without_multi(UPROBE_ATTACH_SELF_ROW),
        skipped_without_multi("uretprobe vs seccomp"),
        uprobe_multi_check(host),
    ]
}

/// The `attach_preflight_checks` rows on a host without uprobe-multi. The
/// journal row only parses the embedded object, so it is still reported.
pub(super) fn premulti_preflight_checks(scope_requested: bool, journal: Check) -> Vec<Check> {
    vec![
        skipped_without_multi("host program preflight"),
        skipped_without_multi(INVENTORY_PREFLIGHT_ROW),
        journal,
        skipped_without_multi("lifecycle preflight"),
        if scope_requested {
            skipped_without_multi("scope preflight")
        } else {
            not_applicable("scope preflight", "no requested scope")
        },
    ]
}

/// Name of the inventory-object load row: load-and-release through the
/// real preparation path, never attached.
pub(super) const INVENTORY_PREFLIGHT_ROW: &str = "inventory program preflight";

/// Name of the journal-pair availability row: preflight only. It
/// reports whether this build's production journal object carries a
/// clean pair; it loads nothing, seals nothing, and its result never
/// enables linked mode (the seal derives linkage from the actually
/// loaded pair, not from doctor).
pub(super) const JOURNAL_PAIR_ROW: &str = "journal pair preflight";

/// The one build-limit detail for the journal row: a build that omits
/// the production journal object reports exactly this token on every
/// host, so extra-strict qualification lists it without counting it.
pub(super) const JOURNAL_UNAVAILABLE_IN_BUILD: &str = "unavailable-in-build";

/// Render the attach-derived pair fact as one doctor row. Only a
/// present, flavor-clean pair reads "available"; every other shape
/// reads "unavailable" with its finite reason and warns, because the
/// journal lane is opt-in and its absence must never fail a verdict.
pub(super) fn journal_pair_check(preflight: crate::attach::JournalPairPreflight) -> Check {
    use crate::attach::JournalPairPreflight;
    let status = match preflight {
        JournalPairPreflight::Available => Status::Ok("available".into()),
        JournalPairPreflight::UnavailableInBuild => {
            Status::NotApplicable(BUILD_LIMIT_NOT_IN_BUILD.into())
        }
        JournalPairPreflight::PairMissing(reason) => {
            Status::Warn(format!("unavailable: pair missing ({reason})"))
        }
        JournalPairPreflight::LoadError(reason) => {
            Status::Warn(format!("unavailable: load error ({reason})"))
        }
        JournalPairPreflight::WrongDomain(reason) => {
            Status::Warn(format!("unavailable: wrong domain ({reason})"))
        }
    };
    Check {
        name: JOURNAL_PAIR_ROW.into(),
        status,
    }
}

/// Load-and-release preflight of the embedded Inventory object:
/// `inventory --system` needs it, and doctor once reported OK on kernels
/// where it failed to load. The prepared object drops before return, so
/// no program, link, or map survives the probe.
pub(super) fn inventory_preflight_check() -> Check {
    let name = INVENTORY_PREFLIGHT_ROW.to_string();
    let budget = match crate::capacity::inventory_endpoint_budget(None) {
        Ok(budget) => budget,
        Err(reason) => {
            return Check {
                name,
                status: Status::Fail(reason),
            };
        }
    };
    // The preflight proves the default inventory path: no
    // `--provider-info`, so the opt-in INFO programs are not part
    // of what this row certifies.
    match crate::attach::PreparedInventory::prepare(
        crate::attach::Scope::Pid(std::process::id()),
        budget,
        crate::attach::AttachBackend::Singles,
        false,
    ) {
        Ok(prepared) => {
            drop(prepared);
            Check {
                name,
                status: Status::Ok("available".into()),
            }
        }
        Err(error) => Check {
            name,
            status: Status::Fail(format_preflight_error(error.as_ref())),
        },
    }
}

pub(super) fn attach_preflight_checks(
    pid: Option<u32>,
    cgroup: Option<&Path>,
    progress: DoctorProgress,
) -> Vec<Check> {
    let self_pid = std::process::id();
    let host = crate::attach::Session::preflight(&crate::attach::Scope::Pid(self_pid));
    let lifecycle = host.as_ref().is_ok_and(|fact| fact.lifecycle);
    let host_scope = host.as_ref().is_ok_and(|fact| fact.scope);
    let host_check = match host {
        Ok(_) => Check {
            name: "host program preflight".into(),
            status: Status::Ok("available".into()),
        },
        Err(error) => Check {
            name: "host program preflight".into(),
            status: Status::Fail(format_preflight_error(error.as_ref())),
        },
    };
    let status = |available| {
        if available {
            Status::Ok("available".into())
        } else {
            Status::Warn("unavailable".into())
        }
    };
    let scope = match (pid, cgroup) {
        (None, None) => not_applicable("scope preflight", "no requested scope"),
        (pid, cgroup) => {
            let pid_scope = pid.is_none_or(|pid| {
                if pid == self_pid {
                    host_scope
                } else {
                    crate::attach::Session::preflight(&crate::attach::Scope::Pid(pid))
                        .is_ok_and(|fact| fact.scope)
                }
            });
            let cgroup_scope = cgroup.is_none_or(|path| {
                crate::scope::capture_cgroup(path)
                    .and_then(|scope| crate::attach::Session::preflight(&scope))
                    .is_ok_and(|fact| fact.scope)
            });
            Check {
                name: "scope preflight".into(),
                status: status(pid_scope && cgroup_scope),
            }
        }
    };
    progress.announce(DoctorPhase::InventoryPreflight);
    vec![
        host_check,
        inventory_preflight_check(),
        journal_pair_check(crate::attach::journal_pair_preflight()),
        Check {
            name: "lifecycle preflight".into(),
            status: status(lifecycle),
        },
        scope,
    ]
}

/// Uses capture's complete preparation and mandatory lifecycle ownership. The
/// diagnostic link shares Session teardown ordering.
pub(super) fn bpf_checks(
    host: crate::attach::MultiHostVerdict,
    progress: DoctorProgress,
) -> Vec<Check> {
    bpf_checks_with_seccomp(
        crate::attach::Session::diagnostic(),
        attach_self_probe,
        || {
            progress.announce(DoctorPhase::UretprobeConfinement);
            uretprobe_seccomp_check()
        },
        || uprobe_multi_check(host),
    )
}

pub(super) fn bpf_checks_with_seccomp<T>(
    setup: anyhow::Result<T>,
    diagnostic: impl FnOnce(&mut T) -> Result<(), String>,
    seccomp: impl FnOnce() -> Check,
    multi: impl FnOnce() -> Check,
) -> Vec<Check> {
    let setup_succeeded = setup.is_ok();
    let mut checks = bpf_checks_with(setup, diagnostic);
    checks.push(if setup_succeeded {
        seccomp()
    } else {
        not_applicable(
            "uretprobe vs seccomp",
            "unavailable: shared capture setup refused; active probe skipped",
        )
    });
    // The independent scratch proof is needed even if full capture setup fails.
    checks.push(multi());
    checks
}

/// The self-probe row: `(self)` because the anchor is the observer's
/// own libc mapping, falling back to an offset in its own text (the
/// self-exe link) for static linkage — never libc alone. The diagnostic
/// session links it on multi hosts and keeps the perf single elsewhere.
/// One constant for
/// the producer and the tier classifier, so the two cannot drift
/// again (F-09).
pub(super) const UPROBE_ATTACH_SELF_ROW: &str = "uprobe attach (self)";

pub(super) fn bpf_checks_with<T>(
    setup: anyhow::Result<T>,
    diagnostic: impl FnOnce(&mut T) -> Result<(), String>,
) -> Vec<Check> {
    match setup {
        Ok(mut session) => {
            let status = match diagnostic(&mut session) {
                Ok(()) => Status::Ok("attached and detached".into()),
                Err(error) => Status::Fail(error),
            };
            vec![
                Check {
                    name: "BPF map create".into(),
                    status: Status::Ok(String::new()),
                },
                Check {
                    name: UPROBE_ATTACH_SELF_ROW.into(),
                    status,
                },
            ]
        }
        Err(error) => vec![
            Check {
                name: "BPF map create".into(),
                status: Status::Fail(format_preflight_error(error.as_ref())),
            },
            Check {
                name: UPROBE_ATTACH_SELF_ROW.into(),
                status: Status::Fail("skipped: shared capture setup failed".into()),
            },
        ],
    }
}

/// Whether a uretprobe on this kernel would kill a seccomp-confined target.
///
/// Informational, and deliberately absent from `capability_tier`: an affected
/// kernel captures perfectly well from every unconfined target, so this is a
/// property of the *pairing* of kernel and target, not a capability this host
/// lacks. Folding an environmental fact into the tier is exactly the mistake
/// `c1e1192` removed when it dropped the `uname` row from it.
///
/// `Warn`, not `Fail`, for the same reason: nothing here is broken, but an
/// operator pointing this host at a hardened process needs to know first.
pub(super) fn uretprobe_seccomp_check() -> Check {
    let status = match crate::uretprobe_hazard::probe_kernel() {
        crate::uretprobe_hazard::KernelVerdict::Clean => Status::Ok(
            "the trampoline's syscall is exempt from seccomp; confined targets are safe"
                .to_string(),
        ),
        crate::uretprobe_hazard::KernelVerdict::Affected(how) => Status::Warn(format!(
            "attaching a uretprobe kills a seccomp-confined target on this kernel ({how}); \
             captures against confined targets are refused unless \
             --allow-uretprobe-on-confined-target is given"
        )),
        crate::uretprobe_hazard::KernelVerdict::Unknown(why) => {
            Status::Warn(format!("could not be determined: {why}"))
        }
        // DR-K8S-3: the same fact-based cause the capture's refusal names
        // (a restrictive perf_event_paranoid, a dropped CAP_SYS_ADMIN), never
        // a blanket "rerun with sudo".
        crate::uretprobe_hazard::KernelVerdict::NotPermitted(why) => Status::Warn(format!(
            "not assessed: {}",
            crate::uretprobe_hazard::not_permitted_message(
                &why,
                crate::uretprobe_hazard::PrivilegeFacts::current(),
                &crate::caps::current_binary(),
            )
        )),
        // A broken observer build was never assessed: fail with the plain
        // gate message, not an unknown-kernel warning.
        crate::uretprobe_hazard::KernelVerdict::FlavorMismatch(why) => Status::Fail(why),
    };
    Check {
        name: "uretprobe vs seccomp".to_string(),
        status,
    }
}

/// Resolve the anchor (own libc, else an offset in own text), then give the
/// concrete link to Session.
pub(super) fn attach_self_probe(session: &mut crate::attach::Session) -> Result<(), String> {
    let (anchor_path, offset) = self_probe_anchor().map_err(|error| format!("{error:#}"))?;
    session
        .attach_diagnostic_probe(&anchor_path, offset)
        .map_err(|e| format!("{e:#}"))?;
    session.detach_producers().map_err(|e| format!("{e:#}"))
}

/// The required host fact is the same bounded load/self-link used by capture.
/// It does not measure entry or return delivery.
pub(super) fn uprobe_multi_check(host: crate::attach::MultiHostVerdict) -> Check {
    Check {
        name: UPROBE_MULTI_ROW.to_string(),
        status: match host {
            Ok(_) => Status::Ok(
                "scratch program loaded; self-link attached and detached (delivery unmeasured)"
                    .into(),
            ),
            Err(refusal) => Status::Fail(refusal.to_string()),
        },
    }
}

/// What the live-discovery lanes need from the target's dynamic loader, read
/// with nothing but ordinary opens: whether the PT_INTERP loader could be
/// bound at all, whether it defines an executable `_dl_debug_state`, and
/// whether it defines `_r_debug` for the bounded live state read.
///
/// Every failure collapses to the negative classification. Nothing about
/// *which* loader this is may reach the row (design §9.3, §10.1), so this
/// deliberately returns three booleans and never an error string.
pub(super) fn loader_facts(pid: u32) -> (bool, bool, bool) {
    loader_facts_from(&loader_sample_exes(pid))
}
