//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach/probes_multi.rs

use super::*;

#[derive(Debug)]
pub(crate) enum DynamicLoaderAttachFailure {
    KernelUnavailable(anyhow::Error),
    Provenance(anyhow::Error),
    Registry(anyhow::Error),
    ProgramMissing,
    ProgramType(anyhow::Error),
    InvalidPid,
}

impl std::fmt::Display for DynamicLoaderAttachFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::KernelUnavailable(error)
            | Self::Provenance(error)
            | Self::Registry(error)
            | Self::ProgramType(error) => write!(formatter, "{error:#}"),
            Self::ProgramMissing => {
                formatter.write_str("program dl_debug_state missing from object")
            }
            Self::InvalidPid => formatter.write_str("dynamic loader PID must be non-zero"),
        }
    }
}

#[derive(Default)]
pub(in crate::attach) struct DynamicAttachEvidence {
    pub(in crate::attach) perf: bool,
    pub(in crate::attach) multi: bool,
}

impl DynamicAttachEvidence {
    pub(in crate::attach) fn record<T, E>(
        &mut self,
        multi: bool,
        result: std::result::Result<T, E>,
    ) -> std::result::Result<T, E> {
        if result.is_ok() {
            if multi {
                self.multi = true;
            } else {
                self.perf = true;
            }
        }
        result
    }

    pub(in crate::attach) fn perf_successful(&self) -> bool {
        self.perf
    }

    pub(in crate::attach) fn multi_successful(&self) -> bool {
        self.multi
    }
}

pub(in crate::attach) fn record_dynamic_attach_with<S, T, E>(
    state: &mut S,
    evidence: &mut DynamicAttachEvidence,
    multi: bool,
    attach: impl FnOnce(&mut S) -> std::result::Result<T, E>,
) -> std::result::Result<T, E> {
    evidence.record(multi, attach(state))
}

pub(in crate::attach) fn attach_dynamic_export_with<S, T, E>(
    state: &mut S,
    evidence: &mut DynamicAttachEvidence,
    multi: bool,
    mut attach: impl FnMut(&mut S, bool) -> std::result::Result<T, E>,
    mut detach_return: impl FnMut(&mut S, T),
) -> std::result::Result<(T, T), E> {
    let return_id =
        record_dynamic_attach_with(state, evidence, multi, |state| attach(state, true))?;
    match record_dynamic_attach_with(state, evidence, multi, |state| attach(state, false)) {
        Ok(entry_id) => Ok((entry_id, return_id)),
        Err(error) => {
            detach_return(state, return_id);
            Err(error)
        }
    }
}

/// Renders `e` and every `.source()` beneath it, joined by `: `. Several
/// of aya's error variants (e.g. `ProgramError::SyscallError`) are
/// `#[error(transparent)]`, so `{e}` alone prints only the outer
/// message (`` `perf_event_open` failed ``) and silently drops the
/// actual OS error (`EPERM`/`EACCES`/...) that explains *why* — that
/// detail lives one level down in `.source()`. `anyhow`'s `{:#}` does
/// this same walk for an `anyhow::Error`; this is the equivalent for a
/// plain `std::error::Error` this code does not otherwise wrap, so the
/// per-slot attach failure text below is not silently missing the one
/// fact an operator needs (was it a permission error, and which one).
pub(in crate::attach) fn error_chain(e: &dyn std::error::Error) -> String {
    let mut msg = e.to_string();
    let mut cur = e.source();
    while let Some(src) = cur {
        msg.push_str(": ");
        msg.push_str(&src.to_string());
        cur = src.source();
    }
    msg
}

/// Raw fd of a loaded static twin for the multi `link_create` leaf:
/// resolved once per program before the first group link so a missing
/// program fails fast instead of bisecting into per-slot refusals. The
/// fd stays owned by `ebpf` for the whole attach.
pub(in crate::attach) fn multi_prog_fd(ebpf: &mut Ebpf, program: &'static str) -> Result<RawFd> {
    let probe: &mut UProbe = ebpf
        .program_mut(program)
        .with_context(|| format!("program {program} missing from object"))?
        .try_into()?;
    let fd = probe
        .fd()
        .with_context(|| format!("program {program} has no loaded fd"))?;
    Ok(fd.as_fd().as_raw_fd())
}

/// One dynamic (loader/export) hook through an uprobe-multi link: the
/// target pid filters the link (exact only where [`dynamic_multi_links`]
/// said the filter is proven), one offset, the hook cookie. The program
/// must have loaded with the multi flag; preparation and every dynamic
/// attach read the same `dynamic_multi` decision, so they cannot disagree.
/// The pid must be non-zero (both callers refuse zero first, as the perf
/// path always has); `attach_group` asserts it.
pub(in crate::attach) fn dynamic_multi_attach(
    ebpf: &mut Ebpf,
    program: &'static str,
    pid: u32,
    path: &Path,
    file_offset: u64,
    cookie: u64,
    is_return: bool,
) -> Result<OwnedFd> {
    let prog_fd = multi_prog_fd(ebpf, program)?;
    Ok(attach_group(
        prog_fd,
        pid,
        path,
        std::slice::from_ref(&file_offset),
        std::slice::from_ref(&cookie),
        is_return,
    )?)
}

/// PID filter for a uprobe-multi `link_create` (DR-CLASSIC-PID0): the
/// target under PID scope, which [`select_session_backend`] allows only
/// where the functional probe proved the kernel filter covers every thread
/// of the named process and excludes every other process (and so a later
/// process reusing the PID); 0 (all processes) under cgroup and system
/// scope, which the in-BPF scope gate enforces. The in-BPF PID_FILTER tgid
/// guard every static probe consults via `scope_auth` stays under PID
/// scope as defence in depth.
pub(crate) fn multi_link_pid(scope: UProbeScope) -> u32 {
    match scope {
        UProbeScope::OneProcess(pid) => pid.get(),
        // Never widen to pid 0 for a scope that names one process.
        UProbeScope::CallingProcess => std::process::id(),
        UProbeScope::AllProcesses => 0,
    }
}

impl Session {
    pub(crate) fn attach_dynamic_loader(
        &mut self,
        context: LoaderContextId,
        pid: u32,
        object: PinnedObjectId,
        file_offset: u64,
        cookie: u64,
        objects: &PinnedObjects,
    ) -> std::result::Result<bool, DynamicLoaderAttachFailure> {
        // Per-member attach gate: only the linked object's pin is
        // re-proved here. The engine's pre-attach guard already proved
        // this same object moments ago and the static preflight still
        // sweeps the whole set at plan time; re-sweeping every pinned
        // file on every arm would re-fstat the whole pin set per
        // member. Other objects are proved by their own attaches,
        // which refuse the same way.
        if !objects
            .check_object_unchanged(object)
            .map_err(|error| DynamicLoaderAttachFailure::Provenance(anyhow!(error)))?
        {
            return Err(DynamicLoaderAttachFailure::Provenance(anyhow!(
                "a pinned loader object changed before dynamic attach"
            )));
        }
        if self.has_dynamic_link(context, "dl_debug_state", object, file_offset, cookie) {
            return Ok(false);
        }
        stopped_attachment_admission(self.mutation_stopped(), "dynamic")
            .map_err(DynamicLoaderAttachFailure::Registry)?;
        self.admit_dynamic(context.get(), object, file_offset, cookie)
            .map_err(DynamicLoaderAttachFailure::Registry)?;
        let hook_file = objects
            .hook_file(object)
            .map_err(|error| DynamicLoaderAttachFailure::Registry(anyhow!(error)))?;
        let path = hook_file.path();
        let program = "dl_debug_state";
        // Presence and type are checked once for both mechanisms, with the
        // same errors as before: only a kernel refusal degrades the
        // strategy, never a corrupt object.
        {
            let _: &mut UProbe = self
                .ebpf
                .program_mut(program)
                .ok_or(DynamicLoaderAttachFailure::ProgramMissing)?
                .try_into()
                .map_err(|error| {
                    DynamicLoaderAttachFailure::ProgramType(anyhow::Error::from(error))
                })?;
        }
        // Both mechanisms refuse a zero pid (the perf path always has via
        // its scope); the multi link asserts it.
        if pid == 0 {
            return Err(DynamicLoaderAttachFailure::InvalidPid);
        }
        let id = if self.setup.dynamic_multi() {
            let fd = record_dynamic_attach_with(
                &mut self.ebpf,
                &mut self.dynamic_attach_evidence,
                true,
                |ebpf| dynamic_multi_attach(ebpf, program, pid, &path, file_offset, cookie, false),
            )
            .map_err(|error| {
                DynamicLoaderAttachFailure::KernelUnavailable(anyhow!(
                    "{program} at object {object:?}+{file_offset:#x}: {error:#}"
                ))
            })?;
            IndividualLinkId::Multi(fd)
        } else {
            let point = UProbeAttachPoint {
                location: UProbeAttachLocation::AbsoluteOffset(file_offset),
                cookie: Some(cookie),
            };
            let probe: &mut UProbe = self
                .ebpf
                .program_mut(program)
                .ok_or(DynamicLoaderAttachFailure::ProgramMissing)?
                .try_into()
                .map_err(|error| {
                    DynamicLoaderAttachFailure::ProgramType(anyhow::Error::from(error))
                })?;
            let scope = UProbeScope::OneProcess(
                std::num::NonZeroU32::new(pid).ok_or(DynamicLoaderAttachFailure::InvalidPid)?,
            );
            let id = record_dynamic_attach_with(
                probe,
                &mut self.dynamic_attach_evidence,
                false,
                |probe| probe.attach([point], &path, scope),
            )
            .map_err(|error| {
                DynamicLoaderAttachFailure::KernelUnavailable(anyhow!(
                    "{program} at object {object:?}+{file_offset:#x}: {}",
                    error_chain(&error)
                ))
            })?;
            IndividualLinkId::Perf(id)
        };
        if let Err(changed) = hook_file.check() {
            self.unhook(
                program,
                id,
                DetachQuarantine::Dynamic {
                    context: context.get(),
                    object,
                    file_offset,
                    cookie,
                },
            );
            return Err(DynamicLoaderAttachFailure::Provenance(changed.into()));
        }
        self.book.adopt([RegisteredLink::DynamicUProbe {
            program,
            context,
            object,
            file_offset,
            cookie,
            abi: None,
            id,
        }]);
        Ok(true)
    }

    /// Takes back a hook that is not registered yet.
    fn unhook(&mut self, program: &'static str, id: IndividualLinkId, key: DetachQuarantine) {
        let IndividualLinkId::Perf(id) = id else {
            // A multi link detaches by drop.
            return;
        };
        let detached = self
            .ebpf
            .program_mut(program)
            .with_context(|| format!("program {program} missing during detach"))
            .and_then(|program| {
                let probe: &mut UProbe = program.try_into()?;
                probe.detach(id).map_err(Into::into)
            });
        if let Err(error) = detached {
            self.record_detach_failure(vec![key], format!("detaching {program}: {error:#}"));
        }
    }

    pub(crate) fn attach_dynamic_export(
        &mut self,
        context: LoaderContextId,
        pid: u32,
        target: (PinnedObjectId, u64),
        cookie: u64,
        abi: HookAbi,
        objects: &PinnedObjects,
    ) -> Result<(bool, Option<u64>)> {
        self.require_return_probe_admission()?;
        let (object, file_offset) = target;
        // Same per-object scope as the loader gate above: the export
        // attach re-proves only its target instead of re-sweeping the
        // whole pin set on every member.
        if !objects
            .check_object_unchanged(object)
            .map_err(anyhow::Error::msg)?
        {
            bail!("a pinned export object changed before dynamic attach");
        }
        let (entry_program, return_program) = export_programs(abi);
        if self.has_dynamic_link(context, return_program, object, file_offset, cookie) {
            return Ok((false, None));
        }
        // A provider export's hooks go live here: their completion dates
        // pause thread births, stamped on every return path.
        let _attach_window = crate::discovery::pause::hook_attach_window();
        stopped_attachment_admission(self.mutation_stopped(), "dynamic")?;
        self.admit_dynamic(context.get(), object, file_offset, cookie)?;
        let hook_file = objects.hook_file(object).map_err(anyhow::Error::msg)?;
        let path = hook_file.path();
        if pid == 0 {
            bail!("dynamic export PID must be non-zero");
        }
        let point = || UProbeAttachPoint {
            location: UProbeAttachLocation::AbsoluteOffset(file_offset),
            cookie: Some(cookie),
        };
        let scope = UProbeScope::OneProcess(
            std::num::NonZeroU32::new(pid).context("dynamic export PID must be non-zero")?,
        );
        let dynamic_multi = self.setup.dynamic_multi();
        let mut partial_detach_failures = Vec::new();
        let outcome = attach_dynamic_export_with(
            &mut self.ebpf,
            &mut self.dynamic_attach_evidence,
            dynamic_multi,
            |ebpf, is_return| {
                let program = if is_return {
                    return_program
                } else {
                    entry_program
                };
                if dynamic_multi {
                    return dynamic_multi_attach(
                        ebpf,
                        program,
                        pid,
                        &path,
                        file_offset,
                        cookie,
                        is_return,
                    )
                    .map(IndividualLinkId::Multi)
                    .map_err(|error| {
                        anyhow!("{program} at object {object:?}+{file_offset:#x}: {error:#}")
                    });
                }
                let probe: &mut UProbe = ebpf
                    .program_mut(program)
                    .with_context(|| format!("program {program} missing from object"))?
                    .try_into()?;
                probe
                    .attach([point()], &path, scope)
                    .map(IndividualLinkId::Perf)
                    .map_err(|error| {
                        anyhow!(
                            "{program} at object {:?}+{file_offset:#x}: {}",
                            object,
                            error_chain(&error)
                        )
                    })
            },
            |ebpf, return_id| {
                match return_id {
                    IndividualLinkId::Perf(return_id) => {
                        let result = ebpf
                            .program_mut(return_program)
                            .with_context(|| {
                                format!("program {return_program} missing during partial detach")
                            })
                            .and_then(|program| {
                                let probe: &mut UProbe = program.try_into()?;
                                probe.detach(return_id).map_err(Into::into)
                            });
                        if let Err(error) = result {
                            partial_detach_failures
                                .push(format!("detaching partial {return_program}: {error:#}"));
                        }
                    }
                    // A multi link detaches by drop.
                    IndividualLinkId::Multi(fd) => drop(fd),
                }
            },
        );
        // A failed partial detach quarantines this hook's own identity,
        // recorded before the outcome propagates so the failure is kept
        // even when the attach itself fails too.
        for message in partial_detach_failures {
            self.record_detach_failure(
                vec![DetachQuarantine::Dynamic {
                    context: context.get(),
                    object,
                    file_offset,
                    cookie,
                }],
                message,
            );
        }
        let (entry_id, return_id) = outcome?;
        if let Err(changed) = hook_file.check() {
            for (program, id) in [(entry_program, entry_id), (return_program, return_id)] {
                self.unhook(
                    program,
                    id,
                    DetachQuarantine::Dynamic {
                        context: context.get(),
                        object,
                        file_offset,
                        cookie,
                    },
                );
            }
            return Err(changed.into());
        }
        // Register entry first so selective and terminal drains stop new state
        // before removing the matching return consumer.
        self.book.adopt(
            [(entry_program, entry_id), (return_program, return_id)].map(|(program, id)| {
                RegisteredLink::DynamicUProbe {
                    program,
                    context,
                    object,
                    file_offset,
                    cookie,
                    abi: Some(abi),
                    id,
                }
            }),
        );
        Ok((true, monotonic_ns()))
    }

    pub(crate) fn detach_dynamic_context(
        &mut self,
        context: LoaderContextId,
    ) -> (Vec<DynamicExportIdentity>, bool) {
        if self.book.collecting() {
            // No snapshot/copy or false acknowledgement of a refused detach.
            return (Vec::new(), true);
        }
        let snapshot =
            dynamic_export_snapshot_with(self.book.links(), context, |link| match link {
                RegisteredLink::DynamicUProbe {
                    context,
                    object,
                    file_offset,
                    cookie,
                    abi,
                    ..
                } => (
                    *context,
                    abi.map(|abi| DynamicExportIdentity {
                        object: *object,
                        file_offset: *file_offset,
                        cookie: *cookie,
                        abi,
                    }),
                ),
                RegisteredLink::UProbe { .. }
                | RegisteredLink::MultiUProbe { .. }
                | RegisteredLink::RawTracePoint { .. }
                | RegisteredLink::BtfTracePoint { .. }
                | RegisteredLink::DiagnosticUProbe { .. } => (context, None),
            });
        let failures = self.detach.failures().len();
        if let Ok(leave) = self.book.may_leave() {
            let of_context = |link: &RegisteredLink| link.context() == Some(context);
            let _ = self.detach_links(&leave, of_context, None, &BTreeSet::new());
        }
        (snapshot, self.detach.failures().len() != failures)
    }

    /// Admits one dynamic hook identity against the detach quarantine.
    pub(in crate::attach) fn admit_dynamic(
        &self,
        context: u16,
        object: PinnedObjectId,
        file_offset: u64,
        cookie: u64,
    ) -> Result<()> {
        attachment_admission_for(
            self.detach.quarantine(),
            self.detach.reasons(),
            &ProposedAttachment::Dynamic {
                context,
                object,
                file_offset,
                cookie,
            },
        )
    }

    pub(crate) fn dynamic_per_offset_attached(&self) -> bool {
        self.dynamic_attach_evidence.perf_successful()
    }

    pub(crate) fn dynamic_multi_attached(&self) -> bool {
        self.dynamic_attach_evidence.multi_successful()
    }
}
