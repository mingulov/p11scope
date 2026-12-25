//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach/inventory/activation.rs

use super::*;
use crate::bpf_maps::map_key;

pub(in crate::attach::inventory) enum InventoryAttachRequest<'a> {
    Lifecycle {
        program: &'static str,
        tracepoint: &'static str,
    },
    Entry {
        program: &'static str,
        path: &'a Path,
        file_offset: u64,
        cookie: u64,
    },
    /// Keymeta Task 7 (spec §17.4): one info return (uretprobe) at
    /// an info endpoint's site, attempted after its entry links.
    Return {
        program: &'static str,
        path: &'a Path,
        file_offset: u64,
        cookie: u64,
    },
}

/// One attach group's request: every site of one (object, entry program)
/// selection of one extend, as `(file offset, cookie)` pairs. The kernel
/// link is an immutable offset set: it is created once and closed whole.
pub(in crate::attach::inventory) struct InventoryGroupRequest<'a> {
    pub(in crate::attach::inventory) program: &'static str,
    pub(in crate::attach::inventory) path: &'a Path,
    pub(in crate::attach::inventory) sites: &'a [(u64, u64)],
}

/// What one group attach produced: the live links (one per bisect leaf;
/// one in the ordinary case) and the sites the kernel refused, by index
/// into the request's `sites`, each with its own error.
pub(in crate::attach::inventory) struct InventoryGroupAttach<L> {
    pub(in crate::attach::inventory) links: Vec<L>,
    pub(in crate::attach::inventory) refused: Vec<(usize, std::io::Error)>,
}

impl<L> InventoryGroupAttach<L> {
    /// Itself, unless the file changed while it was hooked: then the links are
    /// detached and every one of the `sites` is refused. A link that cannot be
    /// detached stays in custody.
    pub(in crate::attach::inventory) fn unless_changed(
        mut self,
        io: &mut impl InventoryLinkIo<Link = L>,
        hook: &crate::discovery::identity::HookFile,
        sites: usize,
    ) -> Self {
        if let Err(changed) = hook.check() {
            self.links.retain_mut(|link| io.detach(link).is_err());
            self.refused = (0..sites)
                .map(|site| (site, std::io::Error::other(changed.to_string())))
                .collect();
        }
        self
    }
}

pub(in crate::attach::inventory) trait InventoryLinkIo {
    type Link;
    fn publish_endpoint(&mut self, endpoint: u32, object: PinnedObjectId) -> Result<()>;
    fn attach(&mut self, request: InventoryAttachRequest<'_>) -> Result<Self::Link>;
    fn detach(&mut self, link: &mut Self::Link) -> Result<()>;
    fn attachment_error(&self, _link: &Self::Link) -> Option<String> {
        None
    }
    /// One uprobe-multi group (Multi backend only). `Unsupported` and
    /// `Exhausted` halt the group: no link reaches custody, and the leaf
    /// links a bisect had already created are closed and counted
    /// (`closed_leaves`). Every other refusal is isolated per site. An IO
    /// without multi support refuses.
    fn attach_entry_group(
        &mut self,
        _request: InventoryGroupRequest<'_>,
    ) -> std::result::Result<InventoryGroupAttach<Self::Link>, BisectHalt> {
        Err(BisectHalt {
            halt: scopekit_uprobe_multi::GroupHalt::Unsupported(std::io::Error::from_raw_os_error(
                libc::EOPNOTSUPP,
            )),
            closed_leaves: 0,
        })
    }
    /// Keymeta Task 7 (spec §17.4): one uretprobe-multi group per
    /// (object, info return program), mirroring `attach_entry_group`.
    /// An IO without multi support refuses.
    fn attach_return_group(
        &mut self,
        _request: InventoryGroupRequest<'_>,
    ) -> std::result::Result<InventoryGroupAttach<Self::Link>, BisectHalt> {
        Err(BisectHalt {
            halt: scopekit_uprobe_multi::GroupHalt::Unsupported(std::io::Error::from_raw_os_error(
                libc::EOPNOTSUPP,
            )),
            closed_leaves: 0,
        })
    }
    /// Keymeta Task 7 (spec §17.4, fix9 R1): publish one endpoint's
    /// info kind after its return link exists (write-once,
    /// read-back, refused re-publication).
    fn publish_info_kind(&mut self, _endpoint: u32, _kind: u8) -> Result<()> {
        bail!("info kind publication needs an INFO_KIND map")
    }

    /// Keymeta Task 7 (spec §17.4, INV-2): revoke one endpoint's
    /// info kind after a later pass proved its names aliased (read,
    /// zero-write, read-back, idempotent), resuming at `resume`
    /// after an earlier yield and starting no map operation at or
    /// past `deadline`.
    fn revoke_info_kind(
        &mut self,
        _endpoint: u32,
        _resume: super::super::RevokeSubstep,
        _deadline: Instant,
        _now: &mut dyn FnMut() -> Instant,
    ) -> Result<super::super::RevokeStepOutcome> {
        bail!("info kind revocation needs an INFO_KIND map")
    }
}

#[derive(Debug, Default)]
pub(in crate::attach::inventory) struct InventoryCleanupReceipt {
    pub(in crate::attach::inventory) attempted: usize,
    pub(in crate::attach::inventory) closed: usize,
    pub(in crate::attach::inventory) failures: Vec<InventoryDetachFailure>,
    pub(super) callback_quiescence_proven: bool,
    /// Keymeta Task 7 (spec §17.4): the INFO_START scrub did not
    /// prove an empty stash (retained links refused it). Explicitly
    /// unproven, never silently dirty.
    pub(in crate::attach::inventory) info_teardown_unproven: bool,
    /// Keymeta Task 7 (spec §17.4): the scrub phase's last concrete
    /// failure, if it transferred unproven.
    pub(in crate::attach::inventory) info_scrub_error: Option<String>,
}

#[derive(Debug)]
pub(in crate::attach::inventory) struct InventoryDetachFailure {
    pub(in crate::attach::inventory) target: InventoryLinkIdentity,
    pub(in crate::attach::inventory) error: anyhow::Error,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::attach::inventory) enum InventoryLinkIdentity {
    Lifecycle(&'static str),
    Entry(u32),
    /// One link of the capture's attach group with this serial (Multi).
    EntryGroup(u32),
    /// Keymeta Task 7 (spec §17.4): one info return link (Singles).
    Return(u32),
    /// Keymeta Task 7 (spec §17.4): one info return-group link with
    /// this serial (Multi).
    ReturnGroup(u32),
}

pub(in crate::attach::inventory) struct InventoryLinked<L> {
    pub(in crate::attach::inventory) target: InventoryLinkIdentity,
    pub(in crate::attach::inventory) handle: L,
}

pub(super) struct InventoryAttachFailure<L> {
    pub(super) error: anyhow::Error,
    pub(super) cleanup: InventoryCleanupReceipt,
    pub(super) links: Vec<InventoryLinked<L>>,
}

impl<L> fmt::Display for InventoryAttachFailure<L> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:#}", self.error)
    }
}

pub(super) fn attach_inventory_with<I: InventoryLinkIo>(
    io: &mut I,
    targets: &InventoryTargets,
) -> std::result::Result<Vec<InventoryLinked<I::Link>>, InventoryAttachFailure<I::Link>> {
    let mut links = Vec::with_capacity(targets.entries.len() + 2);
    let result = (|| -> Result<()> {
        targets.check_unchanged()?;
        // Validate every immutable target before the first lifecycle link too.
        for entry in &targets.entries {
            validate_entry(targets, entry)?;
        }
        for entry in &targets.entries {
            io.publish_endpoint(entry.id, entry.object)
                .with_context(|| format!("publishing Inventory endpoint {}", entry.id))?;
        }
        attach_roots_with(io, &mut links)?;
        for entry in &targets.entries {
            attach_published_entry_with(io, targets, entry, &mut links)?;
        }
        targets.check_unchanged()
    })();
    match result {
        Ok(()) => Ok(links),
        // Acquired resources travel with the original error. Hidden synchronous
        // rollback would starve the same discovery reader as terminal stop.
        Err(error) => Err(InventoryAttachFailure {
            error,
            cleanup: InventoryCleanupReceipt::default(),
            links,
        }),
    }
}

/// One entry's immutable checks: a retained pin, the pin's ABI, and an ID
/// below the prepared object's endpoint capacity N.
pub(in crate::attach::inventory) fn validate_entry(
    targets: &InventoryTargets,
    entry: &InventoryEndpoint,
) -> Result<()> {
    let pin = targets
        .pins
        .get(&entry.object)
        .context("missing Inventory target pin")?;
    ensure!(
        entry.abi == pin.abi(),
        "Inventory target ABI differs from retained pin"
    );
    ensure!(
        u64::from(entry.id) < targets.budget.endpoint_limit(),
        "Inventory endpoint ID exceeds N"
    );
    Ok(())
}

/// The two lifecycle roots, attached once per object. Each link enters
/// custody before its post-acquisition check can fail.
pub(in crate::attach::inventory) fn attach_roots_with<I: InventoryLinkIo>(
    io: &mut I,
    links: &mut Vec<InventoryLinked<I::Link>>,
) -> Result<()> {
    for program in ["sched_process_exec", "sched_process_exit"] {
        let handle = io
            .attach(InventoryAttachRequest::Lifecycle {
                program,
                tracepoint: program,
            })
            .with_context(|| format!("attaching Inventory lifecycle {program}"))?;
        links.push(InventoryLinked {
            target: InventoryLinkIdentity::Lifecycle(program),
            handle,
        });
        if let Some(error) = io.attachment_error(&links.last().unwrap().handle) {
            bail!(error);
        }
    }
    Ok(())
}

/// Attaches one entry whose ENDPOINT_OBJECT binding is already published:
/// pin unchanged before, the link registered immediately, then the
/// post-acquisition custody check and the pin unchanged after. A failure
/// leaves any acquired link in `links`.
pub(in crate::attach::inventory) fn attach_published_entry_with<I: InventoryLinkIo>(
    io: &mut I,
    targets: &InventoryTargets,
    entry: &InventoryEndpoint,
    links: &mut Vec<InventoryLinked<I::Link>>,
) -> Result<()> {
    let pin = targets
        .pins
        .get(&entry.object)
        .context("missing Inventory target pin")?;
    targets
        .check_pin(entry.object)
        .with_context(|| format!("before Inventory entry {}", entry.id))?;
    // Keymeta Task 7 (spec §17.4): info endpoints link the
    // inventory info entry pair; every other endpoint keeps its
    // usage entry.
    let program = match (entry.abi, entry.info_kind) {
        (ElfAbi::Lp64, Some(_)) => "p11_info_entry_lp64",
        (ElfAbi::Ilp32, Some(_)) => "p11_info_entry_ia32",
        (ElfAbi::Lp64, None) => "p11_usage_entry_lp64",
        (ElfAbi::Ilp32, None) => "p11_usage_entry_ia32",
    };
    let hook = pin.renewed().hook_file().clone();
    let path = hook.path();
    let cookie =
        (u64::from(p11scope_ebpf_common::INVENTORY_COOKIE_TAG) << 32) | u64::from(entry.id);
    let mut handle = io
        .attach(InventoryAttachRequest::Entry {
            program,
            path: &path,
            file_offset: entry.file_offset,
            cookie,
        })
        .with_context(|| format!("attaching Inventory entry {}", entry.id))?;
    if let Err(changed) = hook.check()
        && io.detach(&mut handle).is_ok()
    {
        // The target remembers the change as well.
        return Err(match targets.check_pin(entry.object) {
            Err(error) => error.context(changed),
            Ok(()) => changed.into(),
        });
    }
    // Register immediately, before any other post-attach check can fail.
    links.push(InventoryLinked {
        target: InventoryLinkIdentity::Entry(entry.id),
        handle,
    });
    if let Some(error) = io.attachment_error(&links.last().unwrap().handle) {
        bail!(error);
    }
    targets
        .check_pin(entry.object)
        .with_context(|| format!("during Inventory entry {} attachment", entry.id))
}

/// Keymeta Task 7 (spec §17.4): attaches one info return whose entry
/// already linked: pin unchanged before, the link registered
/// immediately, then the post-acquisition custody check and the pin
/// unchanged after. A failure leaves any acquired link in `links`.
/// Callers handle EMFILE (defer + named gap, the endpoint still
/// attaches) apart from deterministic refusals (fail disclosed).
pub(in crate::attach::inventory) fn attach_published_return_with<I: InventoryLinkIo>(
    io: &mut I,
    targets: &InventoryTargets,
    entry: &InventoryEndpoint,
    links: &mut Vec<InventoryLinked<I::Link>>,
) -> Result<()> {
    let pin = targets
        .pins
        .get(&entry.object)
        .context("missing Inventory target pin")?;
    targets
        .check_pin(entry.object)
        .with_context(|| format!("before Inventory return {}", entry.id))?;
    let hook = pin.renewed().hook_file().clone();
    let path = hook.path();
    let cookie =
        (u64::from(p11scope_ebpf_common::INVENTORY_COOKIE_TAG) << 32) | u64::from(entry.id);
    let mut handle = io
        .attach(InventoryAttachRequest::Return {
            program: "p11_info_return",
            path: &path,
            file_offset: entry.file_offset,
            cookie,
        })
        .with_context(|| format!("attaching Inventory return {}", entry.id))?;
    if let Err(changed) = hook.check()
        && io.detach(&mut handle).is_ok()
    {
        // The target remembers the change as well.
        return Err(match targets.check_pin(entry.object) {
            Err(error) => error.context(changed),
            Ok(()) => changed.into(),
        });
    }
    // Register immediately, before any other post-attach check can fail.
    links.push(InventoryLinked {
        target: InventoryLinkIdentity::Return(entry.id),
        handle,
    });
    if let Some(error) = io.attachment_error(&links.last().unwrap().handle) {
        bail!(error);
    }
    targets
        .check_pin(entry.object)
        .with_context(|| format!("during Inventory return {} attachment", entry.id))
}

pub(super) fn stop_inventory_links_with<I: InventoryLinkIo>(
    io: &mut I,
    links: &mut Vec<InventoryLinked<I::Link>>,
) -> InventoryCleanupReceipt {
    let mut receipt = InventoryCleanupReceipt::default();
    let mut uncertain = vec![];
    // The private transaction inserts lifecycle roots first and all ordinary
    // entries afterward. Reverse retirement therefore preserves both roots
    // until every entry has received an attempt, including after failures.
    while let Some(mut link) = links.pop() {
        receipt.attempted += 1;
        match io.detach(&mut link.handle) {
            Ok(()) => receipt.closed += 1,
            Err(error) => {
                receipt.failures.push(InventoryDetachFailure {
                    target: link.target,
                    error,
                });
                uncertain.push(link);
            }
        }
    }
    uncertain.reverse();
    *links = uncertain;
    // FD closure is not an Inventory callback-quiescence protocol.
    receipt
}

/// Ordinary cookies require Aya's fd-backed perf link path. Keep an unexpected
/// representation or registry-transfer error owned and explicitly quarantined.
pub(in crate::attach::inventory) enum KernelInventoryLink {
    Fds(Vec<InventoryFd>),
    UnexpectedUProbe(UProbeLink),
    RegistryUncertain {
        program: &'static str,
        error: String,
    },
}

pub(in crate::attach::inventory) struct AyaInventoryLinkIo<'a> {
    pub(super) ebpf: &'a mut Ebpf,
    pub(super) caller: bool,
    /// `OneProcess` only for the capture facade's PID scope; every other
    /// path is process-wide with BPF scoping.
    pub(super) entry_scope: UProbeScope,
    #[cfg(test)]
    pub(super) before_attach: Option<&'a mut BeforeAttach<'a>>,
}

#[cfg(test)]
pub(super) type BeforeAttach<'a> = dyn FnMut(&InventoryAttachRequest<'_>) -> Result<()> + 'a;

impl AyaInventoryLinkIo<'_> {
    /// One entry or info-return uprobe at a site (the program's ELF
    /// section decides entry vs return): attach, transfer link
    /// custody, and quarantine anything unexpected.
    pub(super) fn attach_uprobe(
        ebpf: &mut Ebpf,
        program: &'static str,
        path: &Path,
        file_offset: u64,
        cookie: u64,
        entry_scope: UProbeScope,
    ) -> Result<KernelInventoryLink> {
        let probe: &mut UProbe = ebpf.program_mut(program).context(program)?.try_into()?;
        let point = UProbeAttachPoint {
            location: UProbeAttachLocation::AbsoluteOffset(file_offset),
            cookie: Some(cookie),
        };
        let id = probe.attach([point], path, entry_scope)?;
        Ok(match probe.take_link(id) {
            Ok(link) => match link.into_fd_links() {
                Ok(links) => {
                    KernelInventoryLink::Fds(links.into_iter().map(InventoryFd::Aya).collect())
                }
                Err(link) => KernelInventoryLink::UnexpectedUProbe(link),
            },
            Err(error) => KernelInventoryLink::RegistryUncertain {
                program,
                error: error.to_string(),
            },
        })
    }
}

impl InventoryLinkIo for AyaInventoryLinkIo<'_> {
    type Link = KernelInventoryLink;

    fn publish_endpoint(&mut self, endpoint: u32, object: PinnedObjectId) -> Result<()> {
        if self.caller {
            callers::publish_caller_endpoint_with(self.ebpf, endpoint, object)
        } else {
            Ok(())
        }
    }

    fn attach(&mut self, request: InventoryAttachRequest<'_>) -> Result<Self::Link> {
        #[cfg(test)]
        if let Some(hook) = self.before_attach.as_mut() {
            hook(&request)?;
        }
        match request {
            InventoryAttachRequest::Lifecycle {
                program,
                tracepoint,
            } => {
                let probe: &mut RawTracePoint = self
                    .ebpf
                    .program_mut(program)
                    .context(program)?
                    .try_into()?;
                let id = probe.attach(tracepoint)?;
                Ok(match probe.take_link(id) {
                    Ok(link) => KernelInventoryLink::Fds(vec![InventoryFd::Aya(link.into())]),
                    Err(error) => KernelInventoryLink::RegistryUncertain {
                        program,
                        error: error.to_string(),
                    },
                })
            }
            InventoryAttachRequest::Entry {
                program,
                path,
                file_offset,
                cookie,
            } => Self::attach_uprobe(
                self.ebpf,
                program,
                path,
                file_offset,
                cookie,
                self.entry_scope,
            ),
            // Keymeta Task 7 (spec §17.4): the info return attaches
            // exactly like an entry (the ELF section makes it a
            // uretprobe), at the same site and cookie.
            InventoryAttachRequest::Return {
                program,
                path,
                file_offset,
                cookie,
            } => Self::attach_uprobe(
                self.ebpf,
                program,
                path,
                file_offset,
                cookie,
                self.entry_scope,
            ),
        }
    }

    fn detach(&mut self, link: &mut Self::Link) -> Result<()> {
        match link {
            KernelInventoryLink::Fds(links) => close_inventory_fds(links),
            KernelInventoryLink::UnexpectedUProbe(_) => {
                bail!("unexpected non-FD Inventory link remains quarantined")
            }
            KernelInventoryLink::RegistryUncertain { program, error } => {
                bail!("Inventory {program} link remains owned by its program registry: {error}")
            }
        }
    }

    fn attachment_error(&self, link: &Self::Link) -> Option<String> {
        match link {
            KernelInventoryLink::Fds(links) if links.len() == 1 => None,
            KernelInventoryLink::Fds(links) => Some(format!(
                "Inventory Singles created {} FD links",
                links.len()
            )),
            KernelInventoryLink::UnexpectedUProbe(_) => {
                Some("Inventory cookie attachment returned a non-FD link".into())
            }
            KernelInventoryLink::RegistryUncertain { program, error } => Some(format!(
                "Inventory {program} could not transfer link custody: {error}"
            )),
        }
    }

    fn attach_entry_group(
        &mut self,
        request: InventoryGroupRequest<'_>,
    ) -> std::result::Result<InventoryGroupAttach<Self::Link>, BisectHalt> {
        use std::os::fd::{AsFd as _, AsRawFd as _};
        let InventoryGroupRequest {
            program,
            path,
            sites,
        } = request;
        // The program was loaded for uprobe-multi (`load_multi`); a missing
        // or unloaded program refuses every site, never the backend.
        let prog_fd = (|| -> Result<std::os::fd::RawFd> {
            let probe: &mut UProbe = self
                .ebpf
                .program_mut(program)
                .context(program)?
                .try_into()?;
            Ok(probe.fd()?.as_fd().as_raw_fd())
        })();
        let prog_fd = match prog_fd {
            Ok(fd) => fd,
            Err(error) => {
                return Ok(InventoryGroupAttach {
                    links: Vec::new(),
                    refused: (0..sites.len())
                        .map(|index| {
                            (
                                index,
                                std::io::Error::other(format!("Inventory {program}: {error:#}")),
                            )
                        })
                        .collect(),
                });
            }
        };
        // System scope: pid 0, every process. PID scope: the target, so the
        // kernel filter (proven to cover every thread before `prepare`
        // admitted Multi) keeps the breakpoint and the program out of
        // every other process, including one that reuses the PID; the
        // in-BPF PID_FILTER guard in `scope_auth` stays as a second check.
        // One rule with the classic session (`multi_link_pid`).
        let pid = crate::attach::multi_link_pid(self.entry_scope);
        let (links, refused) = scopekit_uprobe_multi::bisect_attach_counted(
            &mut |slice| {
                let (offsets, cookies): (Vec<u64>, Vec<u64>) = slice.iter().copied().unzip();
                scopekit_uprobe_multi::attach_group(prog_fd, pid, path, &offsets, &cookies, false)
            },
            sites,
        )?;
        Ok(InventoryGroupAttach {
            links: links
                .into_iter()
                .map(|fd| KernelInventoryLink::Fds(vec![InventoryFd::Multi(fd)]))
                .collect(),
            refused: refused
                .into_iter()
                .map(|site| (site.index, site.error))
                .collect(),
        })
    }

    fn attach_return_group(
        &mut self,
        request: InventoryGroupRequest<'_>,
    ) -> std::result::Result<InventoryGroupAttach<Self::Link>, BisectHalt> {
        use std::os::fd::{AsFd as _, AsRawFd as _};
        let InventoryGroupRequest {
            program,
            path,
            sites,
        } = request;
        // The return program was loaded plainly; a missing or
        // unloaded program refuses every site, never the backend.
        let prog_fd = (|| -> Result<std::os::fd::RawFd> {
            let probe: &mut UProbe = self
                .ebpf
                .program_mut(program)
                .context(program)?
                .try_into()?;
            Ok(probe.fd()?.as_fd().as_raw_fd())
        })();
        let prog_fd = match prog_fd {
            Ok(fd) => fd,
            Err(error) => {
                return Ok(InventoryGroupAttach {
                    links: Vec::new(),
                    refused: (0..sites.len())
                        .map(|index| {
                            (
                                index,
                                std::io::Error::other(format!("Inventory {program}: {error:#}")),
                            )
                        })
                        .collect(),
                });
            }
        };
        let pid = crate::attach::multi_link_pid(self.entry_scope);
        let (links, refused) = scopekit_uprobe_multi::bisect_attach_counted(
            &mut |slice| {
                let (offsets, cookies): (Vec<u64>, Vec<u64>) = slice.iter().copied().unzip();
                scopekit_uprobe_multi::attach_group(prog_fd, pid, path, &offsets, &cookies, true)
            },
            sites,
        )?;
        Ok(InventoryGroupAttach {
            links: links
                .into_iter()
                .map(|fd| KernelInventoryLink::Fds(vec![InventoryFd::Multi(fd)]))
                .collect(),
            refused: refused
                .into_iter()
                .map(|site| (site.index, site.error))
                .collect(),
        })
    }

    fn publish_info_kind(&mut self, endpoint: u32, kind: u8) -> Result<()> {
        struct MapIo<'b> {
            ebpf: &'b mut Ebpf,
        }
        impl super::super::InfoKindIo for MapIo<'_> {
            fn read_kind(&mut self, endpoint: u32) -> Result<u64> {
                let map: Array<_, u64> = Array::try_from(
                    self.ebpf
                        .map(map_key!("INFO_KIND"))
                        .context("INFO_KIND map")?,
                )?;
                Ok(map.get(&endpoint, 0)?)
            }
            fn write_kind(&mut self, endpoint: u32, value: u64) -> Result<()> {
                let mut map: Array<_, u64> = Array::try_from(
                    self.ebpf
                        .map_mut(map_key!("INFO_KIND"))
                        .context("INFO_KIND map")?,
                )?;
                Ok(map.set(endpoint, value, 0)?)
            }
        }
        super::super::publish_info_kind_with(&mut MapIo { ebpf: self.ebpf }, endpoint, kind)
    }

    fn revoke_info_kind(
        &mut self,
        endpoint: u32,
        resume: super::super::RevokeSubstep,
        deadline: Instant,
        now: &mut dyn FnMut() -> Instant,
    ) -> Result<super::super::RevokeStepOutcome> {
        struct MapIo<'b> {
            ebpf: &'b mut Ebpf,
        }
        impl super::super::InfoKindIo for MapIo<'_> {
            fn read_kind(&mut self, endpoint: u32) -> Result<u64> {
                let map: Array<_, u64> = Array::try_from(
                    self.ebpf
                        .map(map_key!("INFO_KIND"))
                        .context("INFO_KIND map")?,
                )?;
                Ok(map.get(&endpoint, 0)?)
            }
            fn write_kind(&mut self, endpoint: u32, value: u64) -> Result<()> {
                let mut map: Array<_, u64> = Array::try_from(
                    self.ebpf
                        .map_mut(map_key!("INFO_KIND"))
                        .context("INFO_KIND map")?,
                )?;
                Ok(map.set(endpoint, value, 0)?)
            }
        }
        super::super::revoke_info_kind_step(
            &mut MapIo { ebpf: self.ebpf },
            endpoint,
            resume,
            deadline,
            now,
        )
    }
}
