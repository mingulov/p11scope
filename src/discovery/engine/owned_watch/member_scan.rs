//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/engine/owned_watch.rs
//! One owned process: its direct scan, its back-off and its owed rescans.

use super::*;

impl Engine {
    /// Scans one watched member through a fresh transient view and
    /// stages any provider file the scan proves, harvesting the
    /// scan's decoded tables beside it; the member is then settled
    /// (its files are learned). A view that cannot be opened
    /// means the member left (dropped at once, not at the next
    /// enumeration) — unless the capture budget refused the open, which
    /// is not an exit (the member stays, backed off). Any other
    /// unproductive outcome backs the member off until a proof, an
    /// exit, or the horizon drops it. The view opens fresh per scan so
    /// an exec between scans reads as a new image to prove, never a
    /// generation failure. The scan never feeds eviction bookkeeping:
    /// transient views retain nothing, and the frames' own scans mark
    /// what they retain.
    pub(in crate::discovery::engine) fn scan_owned_watch_member(&mut self, pid: u32, now_ns: u64) {
        let image = owned_watch_member_image(self.inputs.proc_root(), pid);
        // Read before the scan: what is mapped during it differs afterwards.
        let state = owned_watch_member_state(self.inputs.proc_root(), pid);
        let Some(entry) = self.owned_watch.owned_watch_members.get_mut(&pid) else {
            return;
        };
        entry.scans = entry.scans.saturating_add(1);
        // A new image (exec) is a new member to prove: restart the
        // streak so it scans at the prompt cadence again.
        if image.is_some() && entry.image.is_some() && entry.image != image {
            entry.unproductive = 0;
            entry.next_eligible_ns = 0;
        }
        if image.is_some() {
            entry.image = image;
        }
        let Ok(id) = self.allocate_view_id() else {
            return;
        };
        // The transient open charges the capture budget like frame
        // scans: its mount-table read is real discovery work.
        let view = match ProcessView::open_with_budget(id, pid, &mut self.budget) {
            Ok(view) => view,
            Err(_) => {
                self.release_view_id(id);
                if self.budget.stopped_now().is_some() {
                    self.backoff_owned_watch_member(pid, now_ns, u64::MAX);
                } else if crate::process::number_is_free(pid) {
                    self.owned_watch.owned_watch_members.remove(&pid);
                }
                // Otherwise the member is alive and the open lost a race
                // (an exec or generation change during acquisition): it
                // stays, unpenalized, for the next watch run.
                return;
            }
        };
        let io_before = self.budget.attempted_io_bytes();
        let broad_admit = self.selection.broad_admit();
        // The scan takes this mark on entry (see the initial scan).
        self.mark_scan_of(pid);
        let cancel = self.inputs.cancel_flag().map(Arc::as_ref);
        let (scan_result, scan_counters) = Self::scan_retained_view(
            &view,
            self.inputs.module_hints(),
            self.inputs.hooks(),
            &mut self.budget,
            broad_admit,
            &mut self.stage_timings,
            &mut self.teardown_deferral,
            cancel,
            None,
            Filing::Acquire(self.handles.filer(), DeferredReason::Live),
        );
        // Telemetry merges quietly (the watch files no gaps of its
        // own); loud loss still publishes through the same path as
        // frame scans.
        self.absorb_watch_scan_counters(scan_counters);
        self.turnover.note_deep_scan();
        let scan_bytes = self.budget.attempted_io_bytes().saturating_sub(io_before);
        // A scan cut short by the member itself proves nothing about
        // it: an exit drops it, an exec (new image) or other generation
        // change rescans promptly. Neither counts as unproductive.
        let exited = view.original_exited().unwrap_or(false);
        let image_changed =
            image.is_some() && owned_watch_member_image(self.inputs.proc_root(), pid) != image;
        let (modules, mut pins, complete) = match scan_result {
            Ok(scan) => scan,
            Err(_) => {
                self.release_view_id(id);
                if exited {
                    self.owned_watch.owned_watch_members.remove(&pid);
                } else if image_changed {
                    self.restart_owned_watch_member(pid);
                } else {
                    // A failed scan proves nothing either way: back off
                    // and keep the member for the horizon.
                    self.backoff_owned_watch_member(pid, now_ns, scan_bytes);
                }
                return;
            }
        };
        // Proofs build unnamed; the consumer names each under the
        // proving view's pidfd once a stride credit is available
        // (INV-2). The view is still held here, and paced-out proofs
        // queue with its pin, so learning later never re-resolves
        // the bare pid.
        let proofs: Vec<OwnedLearnProof> = build_owned_learn_proofs(&modules, &pins, view.id());
        #[cfg(test)]
        {
            self.owned_watch.owned_learn_proofs_built_for_test = self
                .owned_watch
                .owned_learn_proofs_built_for_test
                .saturating_add(proofs.len() as u64);
        }
        self.release_view_id(id);
        if crate::run::capture_diagnostics_on() {
            let tables: usize = modules.iter().map(|module| module.tables.len()).sum();
            let interfaces: usize = modules.iter().map(|module| module.interfaces.len()).sum();
            eprintln!(
                "p11scope: owned-tree watch scanned {pid}: {} modules {tables} tables \
                 {interfaces} interfaces {} proofs",
                modules.len(),
                proofs.len(),
            );
            let mut filed = false;
            #[expect(clippy::disallowed_fields, reason = "the numbers are for the output")]
            for module in &modules {
                if module.tables.is_empty() && module.interfaces.is_empty() {
                    continue;
                }
                if !filed {
                    filed = true;
                    #[expect(clippy::disallowed_fields, reason = "the numbers are for the output")]
                    for pin in pins.pinned() {
                        eprintln!(
                            "p11scope: watch scan filed pin: key={}:{}:{} path={}",
                            pin.key.device.major, pin.key.device.minor, pin.key.inode, pin.path,
                        );
                    }
                }
                let resolved = pins.id_of_scanned(module).is_some();
                eprintln!(
                    "p11scope: watch proof resolution for {}: key={}:{}:{} path={} \
                     mountns={}:{} resolved={}",
                    pid,
                    module.key.device.major,
                    module.key.device.minor,
                    module.key.inode,
                    module.path,
                    module.mount_namespace.device,
                    module.mount_namespace.inode,
                    resolved,
                );
            }
        }
        if proofs.is_empty() {
            if image_changed {
                // The scan read the image the member just left.
                self.restart_owned_watch_member(pid);
                return;
            }
            // No provider proved: back off and keep the member for
            // the horizon (a slow starter still gets rescanned).
            self.backoff_owned_watch_member(pid, now_ns, scan_bytes);
            return;
        }
        // Attempted proofs stage through the paced call, paced-out
        // proofs queue with the proving pin (or refuse loudly when
        // full).
        self.learn_owned_proofs_with_views(&mut pins, &proofs, &[], Some(&view));
        // A proof that did not stage is tried again by another scan.
        let staged = proofs.iter().all(|proof| {
            owned_learn_key(&pins, proof).is_some_and(|key| self.learn.is_filed(&key))
        });
        if complete && staged && state.is_some() {
            if let Some(entry) = self.owned_watch.owned_watch_members.get_mut(&pid) {
                entry.settled = state;
                entry.unproductive = 0;
                entry.next_eligible_ns = now_ns.saturating_add(OWNED_WATCH_SCAN_MIN_NS);
            }
        } else {
            // Something is still open, such as a second table that the
            // loader has not finished: look again within the horizon.
            self.backoff_owned_watch_member(pid, now_ns, scan_bytes);
        }
    }

    /// Backs off one watched member after an unproductive scan: its
    /// next rescan waits out the delay for its streak, so
    /// provider-free mapping-heavy members stop burning every frame
    /// while slow starters stay covered inside the rescan horizon.
    /// A member whose scan cost `scan_bytes` of attempted I/O below the
    /// cheap bound keeps the watch cadence: backing it off saves little
    /// and can miss a late provider load.
    pub(in crate::discovery::engine) fn backoff_owned_watch_member(
        &mut self,
        pid: u32,
        now_ns: u64,
        scan_bytes: u64,
    ) {
        let cheap = scan_bytes < self.owned_watch.owned_watch_cheap_scan_bytes;
        let Some(entry) = self.owned_watch.owned_watch_members.get_mut(&pid) else {
            return;
        };
        entry.unproductive = entry.unproductive.saturating_add(1);
        let mut delay = owned_watch_rescan_delay_ns(entry.unproductive);
        if cheap {
            delay = delay.min(OWNED_WATCH_SCAN_MIN_NS);
        }
        entry.next_eligible_ns = now_ns.saturating_add(delay);
    }

    /// Restarts one watched member's streak: its scan was cut short by
    /// an exec or generation change, not by an absent provider.
    pub(in crate::discovery::engine) fn restart_owned_watch_member(&mut self, pid: u32) {
        if let Some(entry) = self.owned_watch.owned_watch_members.get_mut(&pid) {
            entry.unproductive = 0;
            entry.next_eligible_ns = 0;
        }
    }

    /// Settles what a scan of `view` says about its tables: the rows from
    /// `skips_before` on are the scan's own. When a rescan is owed (the
    /// result), the rows about unread tables wait for it. A row is settled when
    /// a scan sees its file again; it is filed when the file, the program or
    /// the process went first.
    pub(in crate::discovery::engine) fn owe_table_rescan(
        &mut self,
        view: ProcessViewId,
        modules: &[ScannedModule],
        complete: bool,
        skipped: &mut Vec<Skipped>,
        skips_before: usize,
    ) -> bool {
        let mut own = skipped.split_off(skips_before);
        let unfinished = !modules.is_empty() && Self::tables_unfinished(&own);
        // The program was mapping a file while it was read, so the file is not
        // among the modules. That ends by itself too.
        let moving = own.iter().any(|row| row.reason == MAPPING_CHANGED_REASON);
        let refused = refused_tables_reason();
        let gap = modules.iter().any(|module| {
            Self::table_gap_rescan_owed(std::slice::from_ref(module))
                && !(own.iter()).any(|row| row.subject == module.path && row.reason == refused)
        });
        let owed = self.owe_incomplete_owned_rescan(
            view,
            complete,
            !modules.is_empty(),
            unfinished || gap || moving && !modules.is_empty(),
            unfinished || moving,
        );
        let waiting = if owed {
            let mut rows = Self::retract_owed_table_gap_rows(&mut own, modules);
            rows.extend(own.extract_if(.., |row| row.reason == MAPPING_CHANGED_REASON));
            rows
        } else {
            Vec::new()
        };
        // An incomplete scan says nothing about a file it did not reach or
        // did not read to the end.
        let mut rows = self.owned_watch.take_table_rows(view);
        let scanned_ns = crate::attach::monotonic_ns();
        let waiting: Vec<_> = (waiting.into_iter())
            .map(|row| WaitingRow {
                hooked: match rows.iter().find(|old| old.row.subject == row.subject) {
                    Some(old) => old.hooked,
                    None => self.hooked_from_elsewhere(view, modules, &row.subject),
                },
                row,
                scanned_ns,
            })
            .collect();
        rows.retain(|WaitingRow { row, .. }| {
            !modules.iter().any(|module| {
                module.path == row.subject && (complete || module.tables_scan_finished)
            }) && !(own.iter().chain(waiting.iter().map(|new| &new.row))).any(|new| {
                new.subject == row.subject
                    && (names_unknown_tables(&new.reason) || new.reason == MAPPING_CHANGED_REASON)
            })
        });
        own.iter_mut().for_each(name_changing_mappings);
        if complete {
            own.extend(rows.drain(..).map(unread_table_row));
        }
        rows.extend(waiting);
        if !rows.is_empty() {
            self.owned_watch.owed_table_gap_rows.insert(view, rows);
        }
        skipped.append(&mut own);
        owed
    }

    /// What a scan of `view` said about files that moved meanwhile. A program
    /// that was held at each file without hooks lost no call by that: only
    /// others keep the row. The rescan is owed to both.
    pub(in crate::discovery::engine) fn settle_moved_files(
        &mut self,
        view: ProcessViewId,
        pid: u32,
        skipped: &mut Vec<Skipped>,
        skips_before: usize,
    ) {
        if self.unseen.is_held_now(pid) {
            self.owned_watch.forget_moved_files(view);
            let own = skipped.split_off(skips_before);
            let kept = own.into_iter();
            skipped.extend(kept.filter(|row| row.reason != MAPPINGS_KEPT_CHANGING_REASON));
        }
    }

    /// Whether the tables of the file at `path`, which this scan of `view` has
    /// seen, are known whole from another process.
    #[expect(
        clippy::disallowed_fields,
        reason = "the pins say whether the number leads to the known file"
    )]
    pub(in crate::discovery::engine) fn hooked_from_elsewhere(
        &self,
        view: ProcessViewId,
        modules: &[ScannedModule],
        path: &str,
    ) -> bool {
        modules.iter().filter(|seen| seen.path == path).any(|seen| {
            self.publish.modules().iter().any(|known| {
                known.scanned.view != view
                    && self.publish.pinned().is_shown_under(known.object, seen.key)
                    && known.scanned.path == seen.path
                    && known.scanned.tables_scan_finished
                    && !known.scanned.tables.is_empty()
            })
        })
    }

    /// Asks for the owed rescan of `view`. Once this tick has done what an
    /// event needs, it is only another look.
    pub(in crate::discovery::engine) fn request_table_rescan(
        &mut self,
        view: ProcessViewId,
        pid: u32,
    ) {
        self.request_again(pid);
        if let Some(request) = self.refresh_queue.get(&pid) {
            self.owned_watch.table_rescans.insert(view, request.serial);
        }
    }

    /// The tick is over. A rescan that is owed for an open table leaves the
    /// loader hooks of its process in place, unless an event has come since or
    /// the hooks are still to be set.
    pub(in crate::discovery::engine) fn settle_table_rescans(&mut self) {
        for (view, serial) in std::mem::take(&mut self.owned_watch.table_rescans) {
            let Some(pid) = self.view_table.view(view).map(ProcessView::pid) else {
                continue;
            };
            let same = (self.refresh_queue.get(&pid)).is_some_and(|it| it.serial == serial);
            if same
                && self.loader_view_has_live_context(view)
                && !self.retire.intents().contains_key(&view)
                && !self.view_table.exec_rearm_views().contains_key(&view)
            {
                self.refresh_queue.set_asked_by(pid, AskedBy::Look);
            }
        }
    }

    /// An exec at `exec_ns` ended the program of `view`: the rows of its scans
    /// are filed now. A later scan has seen the new program, which is read
    /// again. Zero is an unknown time.
    pub(in crate::discovery::engine) fn file_table_gaps_before(
        &mut self,
        view: ProcessViewId,
        exec_ns: u64,
    ) {
        let rows = self.owned_watch.take_table_rows(view);
        let (new, old): (Vec<_>, Vec<_>) = rows
            .into_iter()
            .partition(|row| exec_ns != 0 && row.scanned_ns.is_some_and(|at| at > exec_ns));
        self.owned_watch.owed_table_gap_rows.insert(view, old);
        self.file_owed_table_gaps_of(view);
        if !new.is_empty() {
            self.owned_watch.owed_table_gap_rows.insert(view, new);
        }
    }

    /// The program of `view` is gone: the rows whose rescan never came are
    /// filed now.
    pub(in crate::discovery::engine) fn file_owed_table_gaps_of(&mut self, view: ProcessViewId) {
        for row in self.owned_watch.take_table_rows(view) {
            let row = unread_table_row(row);
            self.mark_partial(&row.subject, &row.reason);
        }
    }

    /// Capture end: the same for every view.
    pub(in crate::discovery::engine) fn file_owed_table_gaps(&mut self) {
        let views: Vec<_> = (self.owned_watch.owed_table_gap_rows.keys().copied()).collect();
        for row in self.owned_watch.owed_table_gap_rows.values_mut().flatten() {
            name_changing_mappings(&mut row.row);
        }
        for view in views {
            self.file_owed_table_gaps_of(view);
        }
    }

    /// Whether an owned run member's view owes a prompt rescan after this
    /// scan (hostfill-31). A newcomer scanned while it maps its provider
    /// comes back incomplete with nothing proven, and nothing rescans a
    /// retained view without a request: its provider then attached only
    /// from the next worker, hundreds of milliseconds later. An incomplete
    /// scan of an owned member keeps a refresh queued and owes an
    /// expedited frame (the learned-staging hint), so the rescan runs on
    /// the next loop tick instead of the next frame boundary, at most
    /// `OWNED_INCOMPLETE_SCAN_RETRIES` ticks per view (a tick's second
    /// rescan of the same view spends no further retry); then the
    /// partial result and the scan's own gaps stand, as before. Only a scan
    /// that found no module retries (but see `unfinished`): a rescan replaces the view's modules,
    /// so retrying a partial result that already attached could detach it
    /// on a second partial scan. A complete scan, a found module, a stopped
    /// capture budget, or a scope the run does not own owes nothing and
    /// forgets the view's count.
    /// `table_gap` additionally owes a rescan when the scan left a
    /// hook-bearing module with zero decoded tables (see
    /// [`table_gap_rescan_owed`]): a first decode proves no absence, so
    /// the view rescans on a later pass instead of keeping its
    /// getters-only plan forever. It retries under the same bound but
    /// its own counter (`owned_table_gap_scans`): gap retries never
    /// spend the incomplete budget, so a racing newcomer's incomplete
    /// scan still owes its prompt retry after any number of gap ticks,
    /// and the reverse. The bound itself never rises for either.
    ///
    /// `unfinished` says the program loader was still at work on a table, or
    /// the program was still mapping a file. That ends by itself, so every
    /// scope rescans then, and longer (see [`UNFINISHED_TABLES_RETRIES`]).
    pub(in crate::discovery::engine) fn owe_incomplete_owned_rescan(
        &mut self,
        view: ProcessViewId,
        complete: bool,
        found_modules: bool,
        table_gap: bool,
        unfinished: bool,
    ) -> bool {
        // The two grounds exclude each other in production: `found_modules`
        // is `!modules.is_empty()` and `table_gap_rescan_owed` needs a
        // non-empty module list, so a gap always found its modules.
        debug_assert!(
            !(table_gap && !found_modules),
            "a table gap without found modules is impossible"
        );
        let incomplete_retryable = !complete && !found_modules;
        if (!incomplete_retryable && !table_gap)
            || !unfinished
                && (self.owned_run.child_pid().is_none()
                    || !matches!(self.inputs.scope(), Scope::Cgroup { .. }))
            || self.budget.stopped_now().is_some()
        {
            self.owned_watch.owned_incomplete_scans.remove(&view);
            self.owned_watch.owned_table_gap_scans.remove(&view);
            if crate::run::capture_diagnostics_env_on() {
                let _ = crate::sink::try_stderr_line(&format!(
                    "p11scope: owe-incomplete view={} complete={} found={} gap={} owed=false",
                    view.get(),
                    complete,
                    found_modules,
                    table_gap,
                ));
            }
            return false;
        }
        // One retry per inventory tick per ground: the tick's
        // post-retirement rescan of the same view keeps the request
        // without spending another. A ground this scan does not meet
        // forgets its count, so each ground retries its own bound.
        let tick = self.tick.serial();
        let watch = &mut self.owned_watch;
        let spent = [
            (incomplete_retryable, &mut watch.owned_incomplete_scans),
            (table_gap, &mut watch.owned_table_gap_scans),
        ]
        .map(|(met, budget)| spend_retry(budget, met, view, tick));
        let within = |bound| spent.iter().flatten().any(|&count| count <= bound);
        let prompt = within(OWNED_INCOMPLETE_SCAN_RETRIES);
        let owed = prompt || (unfinished && within(UNFINISHED_TABLES_RETRIES));
        // The inventory tick runs on the frame cadence; only an expedited
        // frame lands the rescan inside a short-lived worker's life.
        if prompt {
            self.learn.owe_frame();
        }
        if crate::run::capture_diagnostics_env_on() {
            let _ = crate::sink::try_stderr_line(&format!(
                "p11scope: owe-incomplete view={} complete={} found={} gap={} retry={} gap_retry={} owed={}",
                view.get(),
                complete,
                found_modules,
                table_gap,
                spent[0].unwrap_or(0),
                spent[1].unwrap_or(0),
                owed,
            ));
        }
        owed
    }
}

/// Counts one retry of `view` if this scan `met` the ground, at most one per
/// inventory tick, and returns the count; a ground not met starts anew.
fn spend_retry(
    budget: &mut BTreeMap<ProcessViewId, (u32, u64)>,
    met: bool,
    view: ProcessViewId,
    tick: u64,
) -> Option<u32> {
    if !met {
        budget.remove(&view);
        return None;
    }
    let (count, spent_in) = budget.entry(view).or_insert((0, u64::MAX));
    if *spent_in != tick {
        *count = count.saturating_add(1);
        *spent_in = tick;
    }
    Some(*count)
}

/// A waiting row as it is filed when no rescan can come any more. Where the
/// file had hooks already it keeps the scan's reason, which the known table of
/// the file withdraws.
fn unread_table_row(
    WaitingRow {
        mut row, hooked, ..
    }: WaitingRow,
) -> Skipped {
    if row.reason == unfinished_tables_reason() && !hooked {
        row.reason = unread_tables_reason();
    }
    row
}

/// A refused scan that no rescan follows, while the program runs on.
fn name_changing_mappings(row: &mut Skipped) {
    if row.reason == MAPPING_CHANGED_REASON {
        row.reason = MAPPINGS_KEPT_CHANGING_REASON.into();
    }
}
