//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/attach/inventory/capture.rs

use super::*;

/// What one capture instruments.
pub(crate) enum CaptureScope {
    /// Every process (BPF scoping only).
    System,
    /// One process, by its retained original pidfd. A start-time pin or an
    /// exited process is refused before anything loads.
    Pid(PidPin),
    /// The existing retained cgroup scope; membership is filtered in BPF.
    Cgroup(CgroupCaptureScope),
}

/// Constructor-validated cgroup data. Retain the original Scope and root FD;
/// callers cannot substitute a System/PID scope or reopen an operator path.
#[derive(Clone)]
pub(crate) struct CgroupCaptureScope {
    pub(super) scope: Scope,
}

impl CgroupCaptureScope {
    pub(crate) fn root(&self) -> &std::sync::Arc<std::fs::File> {
        let Scope::Cgroup { dir, .. } = &self.scope else {
            unreachable!("the cgroup constructor validates its scope")
        };
        dir
    }
}

impl CaptureScope {
    pub(crate) fn cgroup(scope: Scope) -> Result<Self> {
        if !matches!(scope, Scope::Cgroup { .. }) {
            bail!("Inventory cgroup capture requires a retained cgroup scope");
        }
        Ok(Self::Cgroup(CgroupCaptureScope { scope }))
    }

    #[cfg(test)]
    pub(crate) fn scope_coverage(&self) -> CaptureScopeCoverage {
        match self {
            Self::System => CaptureScopeCoverage::System,
            Self::Pid(pin) => CaptureScopeCoverage::Pid(ScopeIncarnation {
                pid: pin.pid(),
                start_time: pin.start_time(),
            }),
            Self::Cgroup(_) => CaptureScopeCoverage::Cgroup,
        }
    }

    /// The scope that the hooks are for.
    pub(crate) fn hook_scope(&self) -> Scope {
        match self {
            Self::System => Scope::System,
            Self::Pid(pin) => Scope::Pid(pin.pid()),
            Self::Cgroup(cgroup) => cgroup.scope.clone(),
        }
    }

    pub(crate) fn clone_for_prepare(&self) -> Result<Self> {
        match self {
            Self::System => Ok(Self::System),
            Self::Pid(pin) => Ok(Self::Pid(
                pin.try_clone()
                    .map_err(anyhow::Error::msg)
                    .context("cloning the PID custody for a preparation")?,
            )),
            Self::Cgroup(cgroup) => Ok(Self::Cgroup(cgroup.clone())),
        }
    }

    pub(super) fn into_prepared_scope(self) -> Result<CapturePreparation> {
        Ok(match self {
            Self::System => CapturePreparation {
                scope: Scope::System,
                pid_pin: None,
                held_scope: HeldCaptureScope::System,
            },
            Self::Pid(pin) => {
                require_live_pid_custody(&pin)?;
                let incarnation = ScopeIncarnation {
                    pid: pin.pid(),
                    start_time: pin.start_time(),
                };
                CapturePreparation {
                    scope: Scope::Pid(pin.pid()),
                    pid_pin: Some(pin),
                    held_scope: HeldCaptureScope::Pid(incarnation),
                }
            }
            Self::Cgroup(cgroup) => CapturePreparation {
                held_scope: HeldCaptureScope::Cgroup {
                    _root: std::sync::Arc::clone(cgroup.root()),
                },
                scope: cgroup.scope,
                pid_pin: None,
            },
        })
    }
}

pub(super) struct CapturePreparation {
    pub(super) scope: Scope,
    pub(super) pid_pin: Option<PidPin>,
    pub(super) held_scope: HeldCaptureScope,
}

pub(super) enum HeldCaptureScope {
    System,
    Pid(ScopeIncarnation),
    /// Root custody only; this never proves continuous caller membership.
    Cgroup {
        _root: std::sync::Arc<std::fs::File>,
    },
}

/// One extend quantum: at most `max_entries` attach attempts before
/// `deadline`. What does not fit returns in the receipt's `deferred`.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ExtendWindow {
    pub(super) max_entries: usize,
    pub(super) deadline: Instant,
}

impl ExtendWindow {
    pub(crate) fn new(max_entries: usize, deadline: Instant) -> Result<Self> {
        if max_entries == 0 {
            bail!("Inventory extend window must permit a positive number of entries");
        }
        Ok(Self {
            max_entries,
            deadline,
        })
    }

    /// The entry bound (scripted facades honour it, like [`ReadWindow::max_rows`]).
    #[cfg(test)]
    pub(crate) fn max_entries(&self) -> usize {
        self.max_entries
    }
}

/// One read quantum: at most `max_rows` CALLER_USE keys (or discovery
/// records) before `deadline`.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ReadWindow {
    pub(super) max_rows: usize,
    pub(super) deadline: Instant,
    /// Set by [`Self::at_end`].
    pub(super) patience: FilePatience,
}

impl ReadWindow {
    pub(crate) fn new(max_rows: usize, deadline: Instant) -> Result<Self> {
        if max_rows == 0 {
            bail!("Inventory read window must permit a positive number of rows");
        }
        Ok(Self {
            max_rows,
            deadline,
            patience: FilePatience::PassFollows,
        })
    }

    /// For the readings after the stop request: files that are read again
    /// have a limited time now, because no pass follows, and none at all once
    /// the user has asked a second time.
    pub(crate) fn at_end(self, asked_twice: bool) -> Self {
        let patience = if asked_twice {
            FilePatience::Over
        } else {
            FilePatience::Last
        };
        Self { patience, ..self }
    }

    #[cfg(test)]
    pub(crate) fn is_at_end(&self) -> bool {
        self.patience != FilePatience::PassFollows
    }

    #[cfg(test)]
    pub(crate) fn waits_for_files(&self) -> bool {
        self.patience != FilePatience::Over
    }

    /// The row bound (scripted facades honour it).
    pub(crate) fn max_rows(&self) -> usize {
        self.max_rows
    }

    pub(crate) fn deadline(&self) -> Instant {
        self.deadline
    }
}

/// One loaded object's identity domain. Cookies are tickets inside one
/// domain only; two domains' cookies are never comparable, so this type
/// has equality and nothing else (no order, no numeric access).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct NativeDomainId(pub(super) u64);

pub(super) static NEXT_DOMAIN: AtomicU64 = AtomicU64::new(1);

impl NativeDomainId {
    /// The single minting point for every native identity domain in the
    /// process: the Inventory capture here and the Detailed (C6) object
    /// alike must mint through it, so no two loaded objects ever share
    /// a domain.
    pub(crate) fn try_mint() -> Result<Self> {
        mint_domain_from(&NEXT_DOMAIN)
    }

    /// Opaque identity word for sealed journal-domain minting (H8): the
    /// process-unique domain tag as the model domain's native-source word.
    /// Equality only; never ordered or compared across domains beyond the
    /// model key's own equality. Only the journal child may call this.
    pub(crate) fn journal_tag(self) -> u64 {
        self.0
    }

    #[cfg(test)]
    pub(crate) fn mint() -> Self {
        Self::try_mint().expect("test domain allocation is not exhausted")
    }
}

pub(super) fn mint_domain_from(counter: &AtomicU64) -> Result<NativeDomainId> {
    let value = counter
        .try_update(Ordering::Relaxed, Ordering::Relaxed, |next| {
            if next == 0 { None } else { next.checked_add(1) }
        })
        .map_err(|_| anyhow::anyhow!("native identity domain exhausted"))?;
    Ok(NativeDomainId(value))
}

/// A TASK_COOKIE ticket tagged with the domain that issued it. Equality
/// only: a cookie is comparable with another of the same domain and with
/// nothing else, never as a number.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct DomainCookie {
    pub(super) domain: NativeDomainId,
    pub(super) cookie: u64,
}

impl DomainCookie {
    pub(crate) fn new(domain: NativeDomainId, cookie: u64) -> Self {
        Self { domain, cookie }
    }

    pub(crate) fn domain(&self) -> NativeDomainId {
        self.domain
    }

    pub(crate) fn ticket(&self) -> u64 {
        self.cookie
    }

    /// A scripted ticket for binder tests (never a host read).
    #[cfg(test)]
    pub(crate) fn scripted(domain: NativeDomainId, cookie: u64) -> Self {
        Self::new(domain, cookie)
    }
}

/// The process incarnation a PID-scoped capture was opened for: the pid
/// and the `/proc` start time its pin retained (`None` when unreadable —
/// no caller can then be proven to be this incarnation).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ScopeIncarnation {
    pub pid: u32,
    pub start_time: Option<u64>,
}

/// Capture coverage is explicit. A cgroup root does not carry the machine's
/// or one PID incarnation's continuous-membership authority.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CaptureScopeCoverage {
    System,
    Pid(ScopeIncarnation),
    Cgroup,
}

/// Where the retained targets for a delta's objects come from: the attach
/// set in production. The facade takes shared clones; it never borrows.
pub(crate) trait CaptureTargets {
    fn target(&self, object: AttachObjectId) -> Option<&RetainedInventoryTarget>;
    /// What discovery last knew of the processes mapping `object`: the
    /// first estimate of a uprobe-multi link's cost (`multi_link_sites`).
    fn mappers(&self, _object: AttachObjectId) -> MapperEstimate {
        MapperEstimate::Unknown
    }
}

impl CaptureTargets for InventoryAttachSet {
    fn target(&self, object: AttachObjectId) -> Option<&RetainedInventoryTarget> {
        InventoryAttachSet::target(self, object)
    }

    fn mappers(&self, object: AttachObjectId) -> MapperEstimate {
        InventoryAttachSet::mappers(self, object)
    }
}

/// Retained scope custody. PID states track the original process; cgroup
/// custody tracks the original root through terminal reads. Every non-held
/// PID state is sticky; `at_ns` (CLOCK_MONOTONIC) is the
/// earliest instant the coverage can have stopped being proven: the exec
/// record's own instant, else the last poll or health read that still
/// proved custody.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ScopeCustody {
    System,
    /// The original cgroup root remains held, including after detach. This
    /// says nothing about active links or continuous caller residency.
    CgroupHeld,
    /// The original pidfd is live, its leader thread is alive, and no
    /// lifecycle record was lost or seen: every entry link fires for it.
    PidHeld,
    /// The retained original pidfd proved exit without earlier uncertainty.
    /// This preserves only historical counts of its already-bound image.
    PidExited {
        at_ns: u64,
        proof: OriginalPidExit,
    },
    /// The process lives, but coverage from `at_ns` on is unproven: an
    /// exec of the target (a nonleader exec replaces the task the entries
    /// were bound to), its leader thread exited (OneProcess entries stop
    /// firing), or lifecycle evidence was lost.
    PidUnproven {
        at_ns: u64,
        reason: String,
    },
    /// The original exited, or custody could not be checked.
    PidLost {
        at_ns: u64,
        reason: String,
    },
}

/// An irreversible fact about the capture's original pin, never current
/// process or semantic authority. Only a successful original-pidfd poll mints it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct OriginalPidExit {
    pub(super) domain: NativeDomainId,
    pub(super) scope: ScopeIncarnation,
}

impl OriginalPidExit {
    pub(super) fn from_poll(
        domain: NativeDomainId,
        scope: ScopeIncarnation,
        pin: &PidPin,
        poll: &CustodyPoll,
    ) -> Option<Self> {
        (matches!(poll, CustodyPoll::Exited)
            && pin.pidfd().is_ok()
            && scope.start_time.is_some()
            && scope.pid == pin.pid()
            && scope.start_time == pin.start_time())
        .then_some(Self { domain, scope })
    }

    pub(crate) fn domain(self) -> NativeDomainId {
        self.domain
    }

    pub(crate) fn scope(self) -> ScopeIncarnation {
        self.scope
    }

    #[cfg(test)]
    pub(crate) fn scripted(domain: NativeDomainId, scope: ScopeIncarnation) -> Self {
        assert!(scope.start_time.is_some());
        Self { domain, scope }
    }
}
