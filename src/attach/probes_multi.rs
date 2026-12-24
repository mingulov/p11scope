//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach.rs

use super::*;

pub(crate) use self::dynamic::*;
pub(super) use self::group_attach::*;
pub(super) use self::group_plan::*;

mod dynamic;
mod group_attach;
mod group_plan;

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

impl Session {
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
            self.setup.policy(),
            self.setup.flavor().unsafe_present,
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
        let pid = multi_link_pid(self.setup.uprobe_scope());
        if roots == StaticRoots::CounterBanks {
            // NativeIo checked the complete grouping/registry envelope before
            // the floor advanced. Its retained extent charge is already in
            // CounterKeepalive and survives even a confirmed clean rollback.
            reserve_counter_multi_link_capacity(&mut self.book.links, targets.len())
                .map_err(|_| anyhow!("private counter registry capacity refused"))?;
            let slots_by_cookie: BTreeMap<_, _> = groups
                .iter()
                .flat_map(|group| &group.members)
                .map(|member| (member.cookie, member.slot.index))
                .collect();
            let links = &mut self.book.links;
            let pairs = &mut self.book.pid_pairs;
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
            let links = &mut self.book.links;
            let pairs = &mut self.book.pid_pairs;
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
            &mut self.book.links,
            &mut self.book.retained_static,
            bundles,
            &[],
            &mut self.book.pid_pairs,
        );
        Ok(outcome)
    }
}

mod dynamic_custody;
