//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach.rs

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

pub(super) fn refused_group_rebuild(
    members: impl IntoIterator<Item = u32>,
    rebuilt_groups: u64,
    reason: &str,
) -> DetachOutcome {
    DetachOutcome {
        pending: None,
        recompleted: Vec::new(),
        rebuild_failures: members
            .into_iter()
            .map(|member| {
                (
                    member,
                    format!("slot {member} was not reattached: {reason}"),
                )
            })
            .collect(),
        rebuilt_groups,
    }
}

/// The smallest requested slot that shares a multi group link with a
/// slot outside the request, if any. Group links are immutable: a
/// bundle drops only when every member is requested, so a partially
/// covered member triggers the explicit group rebuild while fully
/// covered bundles still detach outright.
pub(super) fn find_partial_multi_member(
    links: &[RegisteredLink],
    slots: &BTreeSet<u32>,
) -> Option<u32> {
    slots.iter().copied().find(|slot| {
        links.iter().any(|link| {
            matches!(link, RegisteredLink::MultiUProbe { slots: members, .. }
                if members.contains(slot)
                    && members.iter().any(|member| !slots.contains(member)))
        })
    })
}

/// Every slot sharing a multi group link with `requested`, transitively:
/// partially covered bundles pull in their survivors, and bundles
/// overlapping those survivors join too (a return bundle widened by an
/// entry-refused member shares its sibling's entry bundle). Returns `None`
/// when no multi bundle is partially covered, i.e. the plain detach path
/// applies: whole bundles, singles, and unlinked slots.
/// True when every deferred group slot was terminally submitted.
/// The mint proves the deferred set against the submitted set; an empty
/// deferral proves vacuously.
pub(super) fn deferred_slots_proven(deferred: &BTreeSet<u32>, submitted: &BTreeSet<u32>) -> bool {
    deferred.iter().all(|slot| submitted.contains(slot))
}

pub(super) fn plan_group_rebuild(
    links: &[RegisteredLink],
    requested: &BTreeSet<u32>,
) -> Option<BTreeSet<u32>> {
    find_partial_multi_member(links, requested)?;
    let mut affected: BTreeSet<u32> = requested.clone();
    loop {
        let mut grown = false;
        for link in links {
            let RegisteredLink::MultiUProbe { slots: members, .. } = link else {
                continue;
            };
            if members.iter().any(|member| affected.contains(member))
                && members.iter().any(|member| !affected.contains(member))
            {
                affected.extend(members.iter().copied());
                grown = true;
            }
        }
        if !grown {
            break;
        }
    }
    Some(affected)
}

/// How many live multi groups one rebuild disturbs: bundles sharing a
/// member are sides of one group (a return bundle widened by refusals
/// still shares its sibling's entry bundle), disjoint bundles are
/// distinct groups. Each disturbed group is one published gap window.
pub(super) fn affected_group_count(links: &[RegisteredLink], affected: &BTreeSet<u32>) -> u64 {
    let mut components: Vec<BTreeSet<u32>> = Vec::new();
    for link in links {
        let RegisteredLink::MultiUProbe { slots: members, .. } = link else {
            continue;
        };
        if !members.iter().any(|member| affected.contains(member)) {
            continue;
        }
        let mut merged: BTreeSet<u32> = members.iter().copied().collect();
        components.retain(|component| {
            if component.intersection(&merged).next().is_none() {
                true
            } else {
                merged.extend(component.iter().copied());
                false
            }
        });
        components.push(merged);
    }
    components.len() as u64
}

#[derive(Default)]
pub(super) struct DynamicAttachEvidence {
    pub(super) perf: bool,
    pub(super) multi: bool,
}

impl DynamicAttachEvidence {
    pub(super) fn record<T, E>(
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

    pub(super) fn perf_successful(&self) -> bool {
        self.perf
    }

    pub(super) fn multi_successful(&self) -> bool {
        self.multi
    }
}

pub(super) fn record_dynamic_attach_with<S, T, E>(
    state: &mut S,
    evidence: &mut DynamicAttachEvidence,
    multi: bool,
    attach: impl FnOnce(&mut S) -> std::result::Result<T, E>,
) -> std::result::Result<T, E> {
    evidence.record(multi, attach(state))
}

pub(super) fn attach_dynamic_export_with<S, T, E>(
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
pub(super) fn error_chain(e: &dyn std::error::Error) -> String {
    let mut msg = e.to_string();
    let mut cur = e.source();
    while let Some(src) = cur {
        msg.push_str(": ");
        msg.push_str(&src.to_string());
        cur = src.source();
    }
    msg
}

#[derive(Debug)]
pub(crate) struct AttachOutcome {
    pub(super) successful: BTreeSet<StaticEndpoint>,
    pub(super) failures: Vec<(u32, String)>,
    pub(super) completed: Vec<SlotCompletion>,
    pub(super) continuity_rounds: Vec<pid_continuity::AttachRound>,
    /// The run stopped early on fd exhaustion: members without a success
    /// or failure entry were never attempted. Fresh attach reports the one
    /// shared summary; the group rebuild records every remainder explicitly.
    pub(super) exhausted: bool,
    /// Slots exhaustion left unfinished (fix6 A3): the summary slot plus
    /// every never-attempted remainder. The engine withholds exactly these
    /// for a next-tick retry; pre-exhaustion real failures are absent.
    pub(super) exhausted_slots: BTreeSet<u32>,
    /// The exhaustion came from `ENFILE` (the system file table), not
    /// `EMFILE`: evidence names the full table from this.
    pub(super) exhausted_enfile: bool,
}

pub(super) fn export_programs(abi: HookAbi) -> (&'static str, &'static str) {
    match abi {
        HookAbi::FunctionList => ("function_list_entry", "function_list_return"),
        HookAbi::InterfaceList => ("interface_list_entry", "interface_list_return"),
        HookAbi::Interface => ("interface_entry", "interface_return"),
    }
}

/// One member of a static attach group: the slot plus its resolved
/// multi-link site (file offset + attach cookie).
#[derive(Debug, Clone)]
pub(super) struct StaticGroupMember {
    pub(super) slot: Slot,
    pub(super) offset: u64,
    pub(super) cookie: u64,
}

/// One multi-attach unit: all slots sharing an attach path AND an entry
/// program take one return link plus one entry link. Members are sorted
/// by slot so link order is deterministic.
#[derive(Debug)]
pub(super) struct StaticGroup {
    pub(super) path: PathBuf,
    pub(super) entry_program: &'static str,
    pub(super) return_program: &'static str,
    pub(super) members: Vec<StaticGroupMember>,
}

// An opened Linux FD has at most ten decimal digits. Include the CString NUL
// in the bound; only the original pinned /proc/self/fd path reaches Counts.
pub(super) const COUNTER_ATTACH_PATH_BYTES: usize = b"/proc/self/fd/".len() + 10 + 1;

pub(super) const COUNTER_GROUP_DIAGNOSTIC_BYTES: usize = 256;

pub(super) fn counter_attach_path_is_valid(path: &Path) -> bool {
    path.as_os_str()
        .as_encoded_bytes()
        .strip_prefix(b"/proc/self/fd/")
        .is_some_and(|digits| {
            !digits.is_empty() && digits.len() <= 10 && digits.iter().all(u8::is_ascii_digit)
        })
}

#[allow(clippy::too_many_arguments)] // Same explicit grouping seam; the journal length flag joins the journal selection.
pub(super) fn group_static_slots_with_roots(
    slots: &[Slot],
    policy: CapturePolicy,
    object_has_unsafe: bool,
    attach_targets: &BTreeMap<u32, (PathBuf, ElfAbi)>,
    roots: StaticRoots,
    expected_counter_mode: Option<CounterMode>,
    journal: bool,
    key_sizes: bool,
) -> Result<Vec<StaticGroup>> {
    if roots == StaticRoots::CounterBanks {
        if policy.counter_mode() != expected_counter_mode || object_has_unsafe {
            bail!(
                "private counter grouping requires the prepared mode's fixed aggregate-only roots"
            );
        }
        // The guard above pinned the policy and the prepared mode together;
        // name that mode in per-slot refusals (every mode reaches here).
        let mode_name = policy
            .counter_mode()
            .or(expected_counter_mode)
            .map_or("counter", CounterMode::name);
        for slot in slots {
            let (path, abi) = attach_targets.get(&slot.index).with_context(|| {
                format!("private {mode_name} target facts missing before grouping")
            })?;
            if *abi != ElfAbi::Lp64 || !counter_attach_path_is_valid(path) {
                bail!("private {mode_name} grouping requires an LP64 retained-FD attach path");
            }
        }
    }
    // Journal sessions reuse Detailed roots with the pair swapped: the
    // journal build carries no unsafe/ia32 entry variants. With
    // `--key-sizes`, length endpoints resolve the length entry and
    // split into their own groups per path (Multi +G/+G); every other
    // slot resolves the single journal entry program. A counter/journal
    // combination is refused at preparation; journal takes precedence here.
    let return_program = if journal {
        "p11_return_journal"
    } else if roots == StaticRoots::CounterBanks {
        "p11_counter_bank_return"
    } else {
        "p11_return"
    };
    let mut by_key: BTreeMap<(PathBuf, &'static str), Vec<StaticGroupMember>> = BTreeMap::new();
    for slot in slots {
        let (path, abi) = attach_targets
            .get(&slot.index)
            .expect("every selected target has retained pinned facts");
        let UProbeAttachPoint {
            location: UProbeAttachLocation::AbsoluteOffset(offset),
            cookie: Some(cookie),
        } = slot_attach_point(slot)
        else {
            unreachable!("static attach points are absolute with cookies");
        };
        let program = if journal {
            journal::journal_entry_program_for_names(slot.descriptor_index, &slot.names, key_sizes)
        } else if roots == StaticRoots::CounterBanks {
            "p11_counter_bank_entry"
        } else {
            entry_program(&slot.semantics, policy, object_has_unsafe, *abi)
        };
        by_key
            .entry((path.clone(), program))
            .or_default()
            .push(StaticGroupMember {
                slot: slot.clone(),
                offset,
                cookie,
            });
    }
    // Per-group returns (spec §8.6): each journal group names its own
    // return program alongside its entry program, and a mixed pair is
    // refused loudly (it would strand the stash). Iteration order is
    // the map's key order, as before.
    let mut groups = Vec::with_capacity(by_key.len());
    for ((path, entry_program), mut members) in by_key {
        members.sort_by_key(|member| member.slot.index);
        let return_program = if journal {
            journal::journal_return_program(entry_program)
        } else {
            return_program
        };
        if journal {
            journal::validate_journal_group_pair(entry_program, return_program)?;
        }
        groups.push(StaticGroup {
            path,
            entry_program,
            return_program,
            members,
        });
    }
    Ok(groups)
}

pub(super) fn reserve_counter_multi_link_capacity(
    links: &mut Vec<RegisteredLink>,
    fresh_len: usize,
) -> std::result::Result<(), counter_banks::BankRefusal> {
    let extra = fresh_len
        .checked_mul(2)
        .ok_or(counter_banks::BankRefusal::Budget)?;
    links
        .len()
        .checked_add(extra)
        .ok_or(counter_banks::BankRefusal::Budget)?;
    links
        .try_reserve_exact(extra)
        .map_err(|_| counter_banks::BankRefusal::Budget)
}

pub(super) fn retain_counter_multi_leaf(
    links: &mut Vec<RegisteredLink>,
    pairs: &mut pid_continuity::PairBook,
    program: &'static str,
    sites: &[(u64, u64)],
    slots_by_cookie: &BTreeMap<u64, u32>,
    attach: impl FnOnce() -> io::Result<OwnedFd>,
) -> io::Result<()> {
    if sites.is_empty()
        || !matches!(
            program,
            "p11_counter_bank_entry" | "p11_counter_bank_return"
        )
    {
        return Err(io::Error::from_raw_os_error(libc::EINVAL));
    }
    if links.len() == links.capacity() {
        return Err(io::Error::from_raw_os_error(libc::ENOMEM));
    }
    let mut slots = Vec::new();
    slots
        .try_reserve_exact(sites.len())
        .map_err(|_| io::Error::from_raw_os_error(libc::ENOMEM))?;
    for &(_, cookie) in sites {
        let slot = slots_by_cookie
            .get(&cookie)
            .copied()
            .filter(|slot| *slot == p11scope_ebpf_common::cookie_slot(cookie))
            .ok_or_else(|| io::Error::from_raw_os_error(libc::EINVAL))?;
        if slots.last().is_some_and(|old| *old >= slot) {
            return Err(io::Error::from_raw_os_error(libc::EINVAL));
        }
        slots.push(slot);
    }
    let mut fds = Vec::new();
    fds.try_reserve_exact(1)
        .map_err(|_| io::Error::from_raw_os_error(libc::ENOMEM))?;
    // All fallible allocation/validation precedes acquisition. The acquired
    // FD enters this already-paid registry before a later bisect can fail.
    let fd = attach()?;
    fds.push(fd);
    links.push(RegisteredLink::MultiUProbe {
        program,
        slots,
        fds,
        registration: pairs.register(),
    });
    Ok(())
}

pub(super) fn group_site_failure(
    program: &'static str,
    path: &Path,
    offset: u64,
    error: &io::Error,
) -> String {
    if matches!(
        program,
        "p11_counter_bank_entry" | "p11_counter_bank_return"
    ) {
        use std::fmt::Write as _;
        let shown = if counter_attach_path_is_valid(path) {
            path
        } else {
            Path::new("<invalid FD path>")
        };
        // At most 23 ASCII program bytes, 24 FD-path bytes, 18 offset bytes,
        // 11 errno bytes and 13 separators: 89 UTF-8 bytes total. The fallback
        // path/error labels are shorter. No intermediate String is allocated.
        let mut message = String::with_capacity(COUNTER_GROUP_DIAGNOSTIC_BYTES);
        write!(message, "{program} at {}+{offset:#x}: ", shown.display())
            .expect("String formatting");
        match error.raw_os_error() {
            Some(errno) => write!(message, "errno {errno}"),
            None => write!(message, "errno unavailable"),
        }
        .expect("String formatting");
        message
    } else {
        format!(
            "{program} at {}+{offset:#x}: {}",
            path.display(),
            error_chain(error)
        )
    }
}

/// One attached group side: the program, its member slots, and the live
/// links (one per bisect leaf). Generic over the link handle so the
/// orchestration unit-tests without fds; production uses `OwnedFd`.
#[derive(Debug)]
pub(super) struct MultiLinkBundle<T> {
    pub(super) program: &'static str,
    pub(super) slots: Vec<u32>,
    pub(super) links: Vec<T>,
}

/// Publish the kept bundles through the same registry path used by initial
/// attachment and survivor rebuilds. Retained facts follow live links.
pub(super) fn publish_kept_multi_bundles(
    links: &mut Vec<RegisteredLink>,
    retained: &mut BTreeMap<u32, RetainedStaticTarget>,
    bundles: Vec<MultiLinkBundle<OwnedFd>>,
    targets: &[RetainedStaticTarget],
    pairs: &mut pid_continuity::PairBook,
) {
    for bundle in bundles {
        links.push(RegisteredLink::MultiUProbe {
            program: bundle.program,
            slots: bundle.slots,
            fds: bundle.links,
            registration: pairs.register(),
        });
    }
    for target in targets {
        if links_cover_slot(links, target.slot.index) {
            retained.insert(target.slot.index, target.clone());
        }
    }
    prune_linkless_retained(retained, links);
}

pub(super) fn attach_target_groups_observed_with<T>(
    groups: &[StaticGroup],
    completed_at: impl FnMut(&Slot) -> Option<u64>,
    attach_link: impl FnMut(
        &'static str,
        &Path,
        &[(u64, u64)],
        bool,
    ) -> pid_continuity::NativeAttempt<T, io::Error>,
) -> Result<(Vec<MultiLinkBundle<T>>, AttachOutcome), BackendFallbackRequired> {
    let (bundles, mut outcome) = attach_target_groups_unsettled(groups, completed_at, attach_link)?;
    if outcome.exhausted {
        // As for singles: after the summary, every member without a completed
        // pair fails explicitly. Groups attach whole, so each kept bundle then
        // belongs entirely to completed or entirely to failed members.
        let mut settled: BTreeSet<u32> = outcome.failures.iter().map(|(slot, _)| *slot).collect();
        settled.extend(outcome.completed.iter().map(|(slot, _)| *slot));
        let enfile = outcome.exhausted_enfile;
        for member in groups.iter().flat_map(|group| &group.members) {
            if settled.insert(member.slot.index) {
                outcome
                    .failures
                    .push(unfinished_after_exhaustion(member.slot.index, enfile));
                outcome.exhausted_slots.insert(member.slot.index);
            }
        }
    }
    Ok((bundles, outcome))
}

/// [`attach_target_groups_with`] without settling unfinished members after
/// exhaustion: the rebuild path records its own `was not reattached` remainder.
pub(super) fn attach_target_groups_unsettled<T>(
    groups: &[StaticGroup],
    mut completed_at: impl FnMut(&Slot) -> Option<u64>,
    mut attach_link: impl FnMut(
        &'static str,
        &Path,
        &[(u64, u64)],
        bool,
    ) -> pid_continuity::NativeAttempt<T, io::Error>,
) -> Result<(Vec<MultiLinkBundle<T>>, AttachOutcome), BackendFallbackRequired> {
    let mut successful = BTreeSet::new();
    let mut failures = Vec::new();
    let mut completed = Vec::new();
    let mut continuity_rounds = Vec::new();
    let mut bundles = Vec::new();
    let mut links_attached = 0usize;
    for group in groups {
        let mut timing = pid_continuity::RoundClock::default();
        let sites: Vec<(u64, u64)> = group
            .members
            .iter()
            .map(|member| (member.offset, member.cookie))
            .collect();
        let (return_links, return_refused) = match bisect_attach(
            &mut |slice| {
                let attempt = attach_link(group.return_program, &group.path, slice, true);
                timing.observe_call(attempt.started_ns);
                attempt.result
            },
            &sites,
        ) {
            Ok(ok) => ok,
            Err(GroupHalt::Unsupported(error)) => {
                return Err(BackendFallbackRequired::unsupported(error));
            }
            Err(GroupHalt::Exhausted(error)) => {
                let first = group.members.first().expect("groups are never empty");
                let enfile = error.raw_os_error() == Some(libc::ENFILE);
                failures.push(exhausted_multi(
                    first.slot.index,
                    successful.len(),
                    links_attached,
                    enfile,
                ));
                return Ok((
                    bundles,
                    AttachOutcome {
                        successful,
                        failures,
                        completed,
                        continuity_rounds,
                        exhausted: true,
                        exhausted_slots: BTreeSet::from([first.slot.index]),
                        exhausted_enfile: enfile,
                    },
                ));
            }
        };
        links_attached += return_links.len();
        let refused: BTreeSet<usize> = return_refused.iter().map(|site| site.index).collect();
        for site in &return_refused {
            let member = &group.members[site.index];
            failures.push((
                member.slot.index,
                group_site_failure(
                    group.return_program,
                    &group.path,
                    member.offset,
                    &site.error,
                ),
            ));
        }
        let paired: Vec<&StaticGroupMember> = group
            .members
            .iter()
            .enumerate()
            .filter(|(index, _)| !refused.contains(index))
            .map(|(_, member)| member)
            .collect();
        for member in &paired {
            successful.insert(
                static_endpoint(group.return_program, member.slot.index)
                    .expect("selected return program is a static endpoint"),
            );
        }
        if !return_links.is_empty() {
            bundles.push(MultiLinkBundle {
                program: group.return_program,
                slots: paired.iter().map(|member| member.slot.index).collect(),
                links: return_links,
            });
        }
        if paired.is_empty() {
            continue;
        }
        let entry_sites: Vec<(u64, u64)> = paired
            .iter()
            .map(|member| (member.offset, member.cookie))
            .collect();
        let (entry_links, entry_refused) = match bisect_attach(
            &mut |slice| {
                let attempt = attach_link(group.entry_program, &group.path, slice, false);
                timing.observe_call(attempt.started_ns);
                attempt.result
            },
            &entry_sites,
        ) {
            Ok(ok) => ok,
            Err(GroupHalt::Unsupported(error)) => {
                return Err(BackendFallbackRequired::unsupported(error));
            }
            Err(GroupHalt::Exhausted(error)) => {
                let enfile = error.raw_os_error() == Some(libc::ENFILE);
                failures.push(exhausted_multi(
                    paired[0].slot.index,
                    successful.len(),
                    links_attached,
                    enfile,
                ));
                return Ok((
                    bundles,
                    AttachOutcome {
                        successful,
                        failures,
                        completed,
                        continuity_rounds,
                        exhausted: true,
                        exhausted_slots: BTreeSet::from([paired[0].slot.index]),
                        exhausted_enfile: enfile,
                    },
                ));
            }
        };
        links_attached += entry_links.len();
        let refused: BTreeSet<usize> = entry_refused.iter().map(|site| site.index).collect();
        for site in &entry_refused {
            let member = paired[site.index];
            failures.push((
                member.slot.index,
                group_site_failure(group.entry_program, &group.path, member.offset, &site.error),
            ));
        }
        let mut entry_slots = Vec::new();
        for (index, member) in paired.iter().enumerate() {
            if refused.contains(&index) {
                continue;
            }
            successful.insert(
                static_endpoint(group.entry_program, member.slot.index)
                    .expect("selected entry program is a static endpoint"),
            );
            completed.push((member.slot.index, completed_at(&member.slot)));
            entry_slots.push(member.slot.index);
        }
        if !entry_links.is_empty() {
            continuity_rounds.push(timing.finish(entry_slots.clone()));
            bundles.push(MultiLinkBundle {
                program: group.entry_program,
                slots: entry_slots,
                links: entry_links,
            });
        }
    }
    Ok((
        bundles,
        AttachOutcome {
            successful,
            failures,
            completed,
            continuity_rounds,
            exhausted: false,
            exhausted_slots: BTreeSet::new(),
            exhausted_enfile: false,
        },
    ))
}

/// Records every survivor a halted rebuild never attempted. A silent
/// link-less survivor would violate the rebuild's exact-evidence rule,
/// so each one carries the halt reason explicitly.
pub(super) fn fail_unreattached(
    failures: &mut Vec<(u32, String)>,
    slots: impl IntoIterator<Item = u32>,
    reason: &str,
) {
    for slot in slots {
        failures.push((slot, format!("slot {slot} was not reattached: {reason}")));
    }
}

/// Drops one dirty round's bundles entries-first, mirroring the detach
/// order [`detach_selected_with`] applies to live links: no return outlives
/// the entry it pairs with.
pub(super) fn detach_rebuild_round<T>(
    detach_bundles: &mut impl FnMut(Vec<MultiLinkBundle<T>>),
    mut bundles: Vec<MultiLinkBundle<T>>,
) {
    bundles.sort_by_key(|bundle| match static_probe_side(bundle.program) {
        Some(ProbeSide::Entry) => 0,
        Some(ProbeSide::Return) => 1,
        None => 2,
    });
    detach_bundles(bundles);
}

pub(super) fn reattach_rebuilt_groups_observed_with<T>(
    groups: &[StaticGroup],
    mut completed_at: impl FnMut(&Slot) -> Option<u64>,
    mut attach_link: impl FnMut(
        &'static str,
        &Path,
        &[(u64, u64)],
        bool,
    ) -> pid_continuity::NativeAttempt<T, io::Error>,
    mut detach_bundles: impl FnMut(Vec<MultiLinkBundle<T>>),
) -> (Vec<MultiLinkBundle<T>>, AttachOutcome) {
    let mut kept = Vec::new();
    let mut successful = BTreeSet::new();
    let mut failures = Vec::new();
    let mut completed = Vec::new();
    let mut continuity_rounds = Vec::new();
    let mut exhausted = false;
    let mut exhausted_slots = BTreeSet::new();
    let mut exhausted_enfile = false;
    for (position, group) in groups.iter().enumerate() {
        let later = || {
            groups[position + 1..]
                .iter()
                .flat_map(|later| later.members.iter().map(|member| member.slot.index))
        };
        let mut remaining: Vec<StaticGroupMember> = group.members.clone();
        while !remaining.is_empty() {
            let round = StaticGroup {
                path: group.path.clone(),
                entry_program: group.entry_program,
                return_program: group.return_program,
                members: std::mem::take(&mut remaining),
            };
            let (bundles, outcome) = match attach_target_groups_unsettled(
                std::slice::from_ref(&round),
                &mut completed_at,
                &mut attach_link,
            ) {
                Ok(ok) => ok,
                Err(sentinel) => {
                    fail_unreattached(
                        &mut failures,
                        round
                            .members
                            .iter()
                            .map(|member| member.slot.index)
                            .chain(later()),
                        &format!("{sentinel:#}"),
                    );
                    return (
                        kept,
                        AttachOutcome {
                            successful,
                            failures,
                            completed,
                            continuity_rounds,
                            exhausted,
                            exhausted_slots,
                            exhausted_enfile,
                        },
                    );
                }
            };
            if outcome.exhausted {
                // The fd table is full: nothing more can attach. The round's
                // bundles drop — a kept return without its entry would strand
                // a partial link — and every member without an entry is
                // recorded explicitly instead of staying silently link-less.
                exhausted = true;
                exhausted_enfile = outcome.exhausted_enfile;
                let failed: BTreeSet<u32> =
                    outcome.failures.iter().map(|(slot, _)| *slot).collect();
                failures.extend(outcome.failures);
                exhausted_slots.extend(outcome.exhausted_slots);
                detach_rebuild_round(&mut detach_bundles, bundles);
                let unattached: Vec<u32> = round
                    .members
                    .iter()
                    .map(|member| member.slot.index)
                    .filter(|slot| !failed.contains(slot))
                    .chain(later())
                    .collect();
                let reason = if exhausted_enfile {
                    "fd table exhausted; the system file table is full (ENFILE)"
                } else {
                    "fd table exhausted; raise RLIMIT_NOFILE (ulimit -n) and retry"
                };
                fail_unreattached(&mut failures, unattached.iter().copied(), reason);
                exhausted_slots.extend(unattached);
                return (
                    kept,
                    AttachOutcome {
                        successful,
                        failures,
                        completed,
                        continuity_rounds,
                        exhausted,
                        exhausted_slots,
                        exhausted_enfile,
                    },
                );
            }
            let partials: BTreeSet<u32> = round
                .members
                .iter()
                .map(|member| member.slot.index)
                .filter(|slot| {
                    outcome.successful.contains(&(*slot, ProbeSide::Return))
                        && !outcome.successful.contains(&(*slot, ProbeSide::Entry))
                })
                .collect();
            // A member refused this round (its return, or its entry beside
            // a partial) already carries its failure: it is not re-rounded,
            // so the refusal is recorded once (F-45).
            let refused: BTreeSet<u32> = outcome.failures.iter().map(|(slot, _)| *slot).collect();
            failures.extend(outcome.failures);
            if partials.is_empty() {
                successful.extend(outcome.successful);
                completed.extend(outcome.completed);
                continuity_rounds.extend(outcome.continuity_rounds);
                kept.extend(bundles);
            } else {
                // The round's links all drop, so none of its successes or
                // completions describe a kept link; the remainder re-rounds
                // and re-completes with its final reactivation time.
                detach_rebuild_round(&mut detach_bundles, bundles);
                remaining = round
                    .members
                    .into_iter()
                    .filter(|member| {
                        !partials.contains(&member.slot.index)
                            && !refused.contains(&member.slot.index)
                    })
                    .collect();
            }
        }
    }
    (
        kept,
        AttachOutcome {
            successful,
            failures,
            completed,
            continuity_rounds,
            exhausted,
            exhausted_slots,
            exhausted_enfile,
        },
    )
}

/// Raw fd of a loaded static twin for the multi `link_create` leaf:
/// resolved once per program before the first group link so a missing
/// program fails fast instead of bisecting into per-slot refusals. The
/// fd stays owned by `ebpf` for the whole attach.
pub(super) fn multi_prog_fd(ebpf: &mut Ebpf, program: &'static str) -> Result<RawFd> {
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
pub(super) fn dynamic_multi_attach(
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
        let path = objects
            .attach_path_for(object)
            .map_err(|error| DynamicLoaderAttachFailure::Registry(anyhow!(error)))?;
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
        let id = if self.dynamic_multi {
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
        self.links.push(RegisteredLink::DynamicUProbe {
            program,
            context,
            object,
            file_offset,
            cookie,
            abi: None,
            id,
        });
        Ok(true)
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
        let path = objects
            .attach_path_for(object)
            .map_err(anyhow::Error::msg)?;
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
        let dynamic_multi = self.dynamic_multi;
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
        // Register entry first so selective and terminal drains stop new state
        // before removing the matching return consumer.
        self.links.extend(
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

    pub(crate) fn has_dynamic_export(
        &self,
        context: LoaderContextId,
        target: (PinnedObjectId, u64),
        cookie: u64,
        abi: HookAbi,
    ) -> bool {
        let (_, return_program) = export_programs(abi);
        self.has_dynamic_link(context, return_program, target.0, target.1, cookie)
    }

    pub(crate) fn has_dynamic_link(
        &self,
        context: LoaderContextId,
        program: &'static str,
        object: PinnedObjectId,
        file_offset: u64,
        cookie: u64,
    ) -> bool {
        self.links.iter().any(|link| {
            matches!(
                link,
                RegisteredLink::DynamicUProbe {
                    program: linked_program,
                    context: linked_context,
                    object: linked_object,
                    file_offset: linked_offset,
                    cookie: linked_cookie,
                    ..
                } if *linked_program == program
                    && *linked_context == context
                    && *linked_object == object
                    && *linked_offset == file_offset
                    && *linked_cookie == cookie
            )
        })
    }

    pub(crate) fn detach_dynamic_context(
        &mut self,
        context: LoaderContextId,
    ) -> (Vec<DynamicExportIdentity>, bool) {
        if self.native_retirement.collected_blocking() {
            // No snapshot/copy or false acknowledgement of a refused detach.
            return (Vec::new(), true);
        }
        let snapshot = dynamic_export_snapshot_with(&self.links, context, |link| match link {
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
        let failures = self.detach_failures.len();
        let _ = self.detach_links(|link| link.context() == Some(context));
        (snapshot, self.detach_failures.len() != failures)
    }

    /// Multi half of [`Session::attach_targets`]: regroups the targets by
    /// (attach path, entry program) and attaches one return link plus one
    /// entry link per group over the 48-loaded twins, target-named under
    /// PID scope (probe-gated) and pid-wide otherwise, with the in-BPF
    /// scope filter as defence in depth (see [`multi_link_pid`]). Late
    /// joiners (live discovery) form their own groups and attach as
    /// additional links; the Task 2.3 rebuild covers retirement and
    /// replacement, not coalescing live groups. A kernel without multi
    /// support aborts with
    /// [`BackendFallbackRequired`] (downcastable through anyhow) so
    /// `start` can rebuild the session on singles.
    pub(super) fn attach_targets_multi(
        &mut self,
        targets: &[Slot],
        attach_targets: &BTreeMap<u32, (PathBuf, ElfAbi)>,
        roots: StaticRoots,
        journal: bool,
        key_sizes: bool,
    ) -> Result<AttachOutcome> {
        let counter_mode = self
            .counter_banks
            .as_ref()
            .map(|banks| banks.geometry_mode());
        let groups = group_static_slots_with_roots(
            targets,
            self.policy,
            self.embedded_flavor.unsafe_present,
            attach_targets,
            roots,
            counter_mode,
            journal,
            key_sizes,
        )?;
        let mut programs: BTreeSet<&'static str> =
            groups.iter().map(|group| group.entry_program).collect();
        programs.extend(groups.iter().map(|group| group.return_program));
        let mut prog_fds = BTreeMap::new();
        for program in programs {
            prog_fds.insert(program, multi_prog_fd(&mut self.ebpf, program)?);
        }
        let pid = multi_link_pid(self.uprobe_scope);
        if roots == StaticRoots::CounterBanks {
            // NativeIo checked the complete grouping/registry envelope before
            // the floor advanced. Its retained extent charge is already in
            // CounterKeepalive and survives even a confirmed clean rollback.
            reserve_counter_multi_link_capacity(&mut self.links, targets.len())
                .map_err(|_| anyhow!("private counter registry capacity refused"))?;
            let slots_by_cookie: BTreeMap<_, _> = groups
                .iter()
                .flat_map(|group| &group.members)
                .map(|member| (member.cookie, member.slot.index))
                .collect();
            let links = &mut self.links;
            let pairs = &mut self.pid_pairs;
            let (_resource_free_bundles, outcome) = attach_target_groups_observed_with(
                &groups,
                |_| monotonic_ns(),
                |program, path, slice, is_return| {
                    let prog_fd = prog_fds
                        .get(program)
                        .copied()
                        .expect("every Counts group side pre-resolved its program fd");
                    let (offsets, cookies): (Vec<u64>, Vec<u64>) = slice.iter().copied().unzip();
                    pid_continuity::NativeAttempt::run(
                        pid_continuity::comparable_monotonic_ns,
                        || {
                            retain_counter_multi_leaf(
                                links,
                                pairs,
                                program,
                                slice,
                                &slots_by_cookie,
                                || attach_group(prog_fd, pid, path, &offsets, &cookies, is_return),
                            )
                        },
                    )
                },
            )?;
            // The generic bundles carry only unit acknowledgements. Every
            // acquired FD already belongs to Session, even on a late halt.
            return Ok(outcome);
        }
        if self.native_selection.is_some() {
            let slots_by_cookie: BTreeMap<_, _> = groups
                .iter()
                .flat_map(|group| &group.members)
                .map(|member| (member.cookie, member.slot.index))
                .collect();
            let links = &mut self.links;
            let pairs = &mut self.pid_pairs;
            let (_resource_free_bundles, outcome) = attach_target_groups_observed_with(
                &groups,
                |_| monotonic_ns(),
                |program, path, slice, is_return| {
                    let prog_fd = prog_fds
                        .get(program)
                        .copied()
                        .expect("every selected group side pre-resolved its program fd");
                    let (offsets, cookies): (Vec<u64>, Vec<u64>) = slice.iter().copied().unzip();
                    let attempt = pid_continuity::NativeAttempt::run(
                        pid_continuity::comparable_monotonic_ns,
                        || attach_group(prog_fd, pid, path, &offsets, &cookies, is_return),
                    );
                    let result = selected_detailed::multi::retain_success(attempt.result, |fd| {
                        links.push(RegisteredLink::MultiUProbe {
                            program,
                            slots: slice
                                .iter()
                                .map(|(_, cookie)| slots_by_cookie[cookie])
                                .collect(),
                            fds: vec![fd],
                            registration: pairs.register(),
                        });
                    });
                    pid_continuity::NativeAttempt {
                        started_ns: attempt.started_ns,
                        result,
                    }
                },
            )?;
            // Every actual fd is already in Session. Unit bundles can be
            // dropped on any later Unsupported without losing native custody.
            return Ok(outcome);
        }
        let (bundles, outcome) = attach_target_groups_observed_with(
            &groups,
            |_| monotonic_ns(),
            |program, path, slice, is_return| {
                let prog_fd = prog_fds
                    .get(program)
                    .copied()
                    .expect("every group side pre-resolved its program fd");
                let (offsets, cookies): (Vec<u64>, Vec<u64>) = slice.iter().copied().unzip();
                pid_continuity::NativeAttempt::run(pid_continuity::comparable_monotonic_ns, || {
                    attach_group(prog_fd, pid, path, &offsets, &cookies, is_return)
                })
            },
        )?;
        publish_kept_multi_bundles(
            &mut self.links,
            &mut self.retained_static,
            bundles,
            &[],
            &mut self.pid_pairs,
        );
        Ok(outcome)
    }

    /// Admits one dynamic hook identity against the detach quarantine.
    pub(super) fn admit_dynamic(
        &self,
        context: u16,
        object: PinnedObjectId,
        file_offset: u64,
        cookie: u64,
    ) -> Result<()> {
        attachment_admission_for(
            &self.detach_quarantine,
            &self.quarantine_reasons,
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
