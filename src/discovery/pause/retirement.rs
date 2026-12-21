//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/pause.rs
//!
//! Collecting timed records for a retirement.

use super::*;

/// Whether the coordinator's own generation is still exactly the one behind
/// this pid. The retained original pin proves it while the child lives; once
/// the child ends, the *unreaped* fork child still holds the pid, so nothing
/// else can be producing records under it and what the ring still holds is
/// this generation's. The owned child's ordinary end is therefore not a lost
/// generation — the same authority `mark_generation_change` already uses.
/// Reaping is what releases the pid to reuse, and a pin that cannot answer
/// stays an error, so neither is ever read as "still mine".
pub(super) fn owned_generation_retained(child: &OwnedChild) -> Result<bool, String> {
    if child.pin().still_the_same() {
        return Ok(true);
    }
    Ok(!child.is_reaped() && child.pin().original_exited()?)
}

pub(super) fn collect_timed_retirement(
    session: &mut dyn EngineSession,
    child: &OwnedChild,
    deadline: Option<u64>,
    stop_candidate_seen: &mut bool,
    pause_owned: bool,
    nested_deadline: &std::cell::Cell<bool>,
    budget: &std::cell::Cell<usize>,
) -> Result<(Vec<DiscoveryRecord>, u64), anyhow::Error> {
    collect_timed_retirement_with(
        child.pid(),
        deadline,
        stop_candidate_seen,
        pause_owned,
        Some(nested_deadline),
        || attach::monotonic_ns().ok_or_else(|| anyhow::anyhow!("monotonic clock read failed")),
        // Shared allowance: staged pops are credit transfers and always
        // proceed, but a ring read consumes one shared credit. At zero
        // room with nothing staged the collect stops with a typed
        // capacity block — never an empty observation — and the retained
        // prefix travels with it.
        || {
            let staged_before = session.staged_discovery_len();
            if budget.get() == 0 && staged_before == 0 {
                return Err(DiscoveryCapacityBlocked.into());
            }
            let item = session.discovery_dequeue()?;
            if item.is_some() && session.staged_discovery_len() == staged_before {
                budget.set(budget.get().saturating_sub(1));
            }
            Ok(item)
        },
        || owned_generation_retained(child).map_err(anyhow::Error::msg),
    )
}

// The explicit callbacks keep deadline, dequeue, and process-generation failure paths testable.
#[allow(clippy::too_many_arguments)]
pub(super) fn collect_timed_retirement_with(
    child_pid: u32,
    deadline: Option<u64>,
    stop_candidate_seen: &mut bool,
    pause_owned: bool,
    nested_deadline: Option<&std::cell::Cell<bool>>,
    mut now_ns: impl FnMut() -> Result<u64, anyhow::Error>,
    mut dequeue: impl FnMut() -> Result<Option<DiscoveryItem>, anyhow::Error>,
    mut same_generation: impl FnMut() -> Result<bool, anyhow::Error>,
) -> Result<(Vec<DiscoveryRecord>, u64), anyhow::Error> {
    let mut records = Vec::new();
    let mut malformed = 0u64;
    let mut unvalidated_records = 0u64;
    loop {
        let before_ns = match now_ns() {
            Ok(now) => now,
            Err(error) => {
                return Err(IncompleteTerminalDrain::new(
                    records,
                    malformed,
                    unvalidated_records,
                    error,
                )
                .into());
            }
        };
        if deadline.is_some_and(|deadline| before_ns > deadline) {
            if let Some(nested_deadline) = nested_deadline {
                nested_deadline.set(true);
            }
            return Err(IncompleteTerminalDrain::new(
                records,
                malformed,
                unvalidated_records,
                anyhow::anyhow!(MSG_NESTED_DEADLINE_BEFORE),
            )
            .into());
        }
        let item = match dequeue() {
            Ok(item) => item,
            Err(error) => {
                // A capacity stop keeps its exact prefix and reports the
                // allowance, never a transport failure: the operation
                // retries after owned items settle.
                if error.is::<DiscoveryCapacityBlocked>() {
                    return Err(IncompleteTerminalDrain::capacity_blocked(
                        records,
                        malformed,
                        unvalidated_records,
                    )
                    .into());
                }
                return Err(IncompleteTerminalDrain::new(
                    records,
                    malformed,
                    unvalidated_records,
                    error,
                )
                .into());
            }
        };
        if let Some(DiscoveryItem::Record(record)) = item.as_ref()
            && pause_owned
            && exact_pid(record) == child_pid
            && record.send_signal_rc == 0
        {
            *stop_candidate_seen = true;
        }
        if let Some(current) = item.as_ref() {
            match same_generation() {
                Ok(true) => {}
                Ok(false) => {
                    match current {
                        DiscoveryItem::Record(_) => {
                            unvalidated_records = unvalidated_records.saturating_add(1)
                        }
                        DiscoveryItem::Malformed => malformed = malformed.saturating_add(1),
                    }
                    return Err(IncompleteTerminalDrain::new(
                        records,
                        malformed,
                        unvalidated_records,
                        anyhow::anyhow!(
                            "owned child generation changed after nested discovery decode"
                        ),
                    )
                    .into());
                }
                Err(error) => {
                    match current {
                        DiscoveryItem::Record(_) => {
                            unvalidated_records = unvalidated_records.saturating_add(1)
                        }
                        DiscoveryItem::Malformed => malformed = malformed.saturating_add(1),
                    }
                    return Err(IncompleteTerminalDrain::new(
                        records,
                        malformed,
                        unvalidated_records,
                        error,
                    )
                    .into());
                }
            }
        }
        let after_ns = match now_ns() {
            Ok(now) => now,
            Err(error) => {
                match item {
                    Some(DiscoveryItem::Record(record)) => records.push(record),
                    Some(DiscoveryItem::Malformed) => malformed = malformed.saturating_add(1),
                    None => {}
                }
                return Err(IncompleteTerminalDrain::new(
                    records,
                    malformed,
                    unvalidated_records,
                    error,
                )
                .into());
            }
        };
        if deadline.is_some_and(|deadline| after_ns > deadline) {
            if let Some(nested_deadline) = nested_deadline {
                nested_deadline.set(true);
            }
            match item {
                Some(DiscoveryItem::Record(record)) => records.push(record),
                Some(DiscoveryItem::Malformed) => malformed = malformed.saturating_add(1),
                None => {}
            }
            return Err(IncompleteTerminalDrain::new(
                records,
                malformed,
                unvalidated_records,
                anyhow::anyhow!(MSG_NESTED_DEADLINE_AFTER),
            )
            .into());
        }
        let Some(item) = item else { break };
        if pause_owned && deadline.is_none() {
            match item {
                DiscoveryItem::Record(_) => {
                    return Err(DeferredDiscoveryItem {
                        before_ns,
                        after_ns,
                        item,
                        terminal_batch: None,
                    }
                    .into());
                }
                DiscoveryItem::Malformed => {
                    malformed = malformed.saturating_add(1);
                    return Ok((records, malformed));
                }
            }
        }
        match item {
            DiscoveryItem::Malformed => {
                malformed = malformed.saturating_add(1);
                return Ok((records, malformed));
            }
            DiscoveryItem::Record(record) => {
                // The record already left the ring, so it belongs to the
                // retained prefix before any validation may reject it.
                records.push(record);
                if let Some(deadline) = deadline {
                    let received = TimedItem {
                        before_ns,
                        after_ns,
                        item: DiscoveryItem::Record(record),
                        terminal_batch: None,
                    };
                    if let Err(error) = validate_received(&received, record.hook_ts_ns, deadline) {
                        return Err(IncompleteTerminalDrain::new(
                            records,
                            malformed,
                            unvalidated_records,
                            anyhow::Error::msg(error),
                        )
                        .into());
                    }
                    if exact_pid(&record) != child_pid
                        || record.send_signal_rc != COALESCED_NO_HELPER_RC
                        || record.status_flags & DISCOVERY_STATUS_COALESCED_NO_HELPER == 0
                    {
                        return Err(IncompleteTerminalDrain::new(
                            records,
                            malformed,
                            unvalidated_records,
                            anyhow::anyhow!("duplicate or unaccounted nested pause record"),
                        )
                        .into());
                    }
                }
            }
        }
    }
    Ok((records, malformed))
}
