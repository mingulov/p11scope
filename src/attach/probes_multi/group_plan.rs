//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/attach/probes_multi.rs

use super::*;

pub(in crate::attach) fn refused_group_rebuild(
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
pub(in crate::attach) fn find_partial_multi_member(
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
pub(in crate::attach) fn deferred_slots_proven(
    deferred: &BTreeSet<u32>,
    submitted: &BTreeSet<u32>,
) -> bool {
    deferred.iter().all(|slot| submitted.contains(slot))
}

pub(in crate::attach) fn plan_group_rebuild(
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
pub(in crate::attach) fn affected_group_count(
    links: &[RegisteredLink],
    affected: &BTreeSet<u32>,
) -> u64 {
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

/// One member of a static attach group: the slot plus its resolved
/// multi-link site (file offset + attach cookie).
#[derive(Debug, Clone)]
pub(in crate::attach) struct StaticGroupMember {
    pub(in crate::attach) slot: Slot,
    pub(in crate::attach) offset: u64,
    pub(in crate::attach) cookie: u64,
}

/// One multi-attach unit: all slots sharing an attach path AND an entry
/// program take one return link plus one entry link. Members are sorted
/// by slot so link order is deterministic.
#[derive(Debug)]
pub(in crate::attach) struct StaticGroup {
    pub(in crate::attach) path: PathBuf,
    pub(in crate::attach) entry_program: &'static str,
    pub(in crate::attach) return_program: &'static str,
    pub(in crate::attach) members: Vec<StaticGroupMember>,
}

// An opened Linux FD has at most ten decimal digits. Include the CString NUL
// in the bound; only the original pinned /proc/self/fd path reaches Counts.
pub(in crate::attach) const COUNTER_ATTACH_PATH_BYTES: usize = b"/proc/self/fd/".len() + 10 + 1;

pub(in crate::attach) const COUNTER_GROUP_DIAGNOSTIC_BYTES: usize = 256;

pub(in crate::attach) fn counter_attach_path_is_valid(path: &Path) -> bool {
    path.as_os_str()
        .as_encoded_bytes()
        .strip_prefix(b"/proc/self/fd/")
        .is_some_and(|digits| {
            !digits.is_empty() && digits.len() <= 10 && digits.iter().all(u8::is_ascii_digit)
        })
}

#[allow(clippy::too_many_arguments)] // Same explicit grouping seam; the journal length flag joins the journal selection.
pub(in crate::attach) fn group_static_slots_with_roots(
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

pub(in crate::attach) fn reserve_counter_multi_link_capacity(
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

pub(in crate::attach) fn retain_counter_multi_leaf(
    links: &mut Vec<RegisteredLink>,
    pairs: &mut pid_continuity::PairBook,
    program: &'static str,
    sites: &[(u64, u64)],
    slots_by_cookie: &BTreeMap<u64, u32>,
    attach: impl FnOnce() -> io::Result<Hook>,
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

pub(in crate::attach) fn group_site_failure(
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
    } else if scopekit_uprobe_multi::is_refusal(error) {
        // About the file; the report names the library.
        format!("{program}: {error}")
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
/// orchestration unit-tests without fds; production uses [`Hook`].
#[derive(Debug)]
pub(in crate::attach) struct MultiLinkBundle<T> {
    pub(in crate::attach) program: &'static str,
    pub(in crate::attach) slots: Vec<u32>,
    pub(in crate::attach) links: Vec<T>,
}

/// Publish the kept bundles through the same registry path used by initial
/// attachment and survivor rebuilds. Retained facts follow live links.
pub(in crate::attach) fn publish_kept_multi_bundles(
    links: &mut Vec<RegisteredLink>,
    retained: &mut BTreeMap<u32, RetainedStaticTarget>,
    bundles: Vec<MultiLinkBundle<Hook>>,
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
