//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/member_stop.rs

use super::*;

impl Engine {
    /// A program goes on with its hooks in place. The clock is read anew: the
    /// pass itself can have taken most of the time.
    fn note_attached_resume(&mut self, since_ns: u64) {
        let stats = &mut self.member_stops.stats;
        stats.attached_resumes = stats.attached_resumes.saturating_add(1);
        let stood = crate::attach::monotonic_ns().map(|now| now.saturating_sub(since_ns));
        if stood.is_some_and(|stood| stood > MEMBER_STOP_HOLD_NS) {
            stats.attached_late = stats.attached_late.saturating_add(1);
        }
    }

    /// Withdraws the member's row, then resumes it through its pidfd. The
    /// row goes first: the hook makes no second row for a tgid, so a file
    /// that a member maps while its old row is still there does not stop
    /// it, and its first calls are lost without a word. A send that fails
    /// while the member lives puts the row back, so a later pass, the bound
    /// and the final release still resume it; the watchdog goes by the run
    /// tree and needs no row. A pin without a pidfd is re-pinned and
    /// accepted only for the same start time. Returns false, with the row
    /// kept, when no resume was sent.
    pub(super) fn resume_member(io: &mut dyn MemberStopIo, pin: &crate::process::PidPin) -> bool {
        Self::resume_member_with(io, pin, &mut |pin| pin.send_signal(libc::SIGCONT))
    }

    pub(super) fn resume_member_with(
        io: &mut dyn MemberStopIo,
        pin: &crate::process::PidPin,
        send: &mut dyn FnMut(&crate::process::PidPin) -> Result<(), String>,
    ) -> bool {
        let fresh;
        let pin = if pin.probe_signal_authority().is_ok() {
            pin
        } else {
            match crate::process::PidPin::open(pin.pid()) {
                Ok(again)
                    if pin.start_time().is_some()
                        && again.start_time() == pin.start_time()
                        && again.probe_signal_authority().is_ok() =>
                {
                    fresh = again;
                    &fresh
                }
                _ => return false,
            }
        };
        // A failed send of an exited member leaves nothing stopped.
        !matches!(
            Self::withdraw_and_send(io, pin.pid(), || {
                send(pin).map_err(|error| (matches!(pin.original_exited(), Ok(true)), error))
            }),
            Err((false, _))
        )
    }

    /// The order of every resume. An error says whether the member is gone;
    /// one that lives has its row back.
    fn withdraw_and_send(
        io: &mut dyn MemberStopIo,
        tgid: u32,
        send: impl FnOnce() -> Result<(), (bool, String)>,
    ) -> Result<(), (bool, String)> {
        let row = io.withdraw(tgid).ok().flatten();
        let sent = send();
        if let (Err((false, _)), Some(row)) = (&sent, row) {
            io.put_back(tgid, row);
        }
        sent
    }

    /// [`Self::resume_member`], keeping the row for a retry on failure
    /// (the next pass's intake re-pins it, bounded).
    pub(super) fn resume_or_retry(
        &mut self,
        io: &mut dyn MemberStopIo,
        pin: &crate::process::PidPin,
        since_ns: u64,
    ) {
        if !Self::resume_member(io, pin) {
            self.keep_for_retry(pin.pid(), since_ns, "no signal authority for the resume");
        }
    }

    /// [`Self::resume_member`] in an intake: a failure retries inside the
    /// bound and is forced at it.
    pub(super) fn resume_or_force(
        &mut self,
        io: &mut dyn MemberStopIo,
        pin: &crate::process::PidPin,
        since_ns: u64,
        now_ns: u64,
    ) {
        if !Self::resume_member(io, pin) {
            self.retry_or_force(
                io,
                pin.pid(),
                since_ns,
                now_ns,
                "no signal authority for the resume",
            );
        }
    }

    /// Keeps a row for a retry inside its bound; at the bound the member
    /// resumes anyway ([`Self::force_resume`]).
    pub(super) fn retry_or_force(
        &mut self,
        io: &mut dyn MemberStopIo,
        tgid: u32,
        since_ns: u64,
        now_ns: u64,
        why: &str,
    ) {
        if now_ns.saturating_sub(since_ns) >= MEMBER_STOP_HOLD_NS {
            self.force_resume(io, tgid, since_ns, why);
        } else {
            self.keep_for_retry(tgid, since_ns, why);
        }
    }

    /// Resumes a stopped member at its bound although it cannot be
    /// pinned, its membership cannot be read, or its pidfd refused the
    /// signal: the 1 s limit holds whatever `/proc` or the descriptor
    /// table do. The number is signalled only while it names the process
    /// the row stopped: its start time precedes the stop, or (start time
    /// unreadable too) the run-tree read does not place it outside;
    /// doubt resumes. A process proven born after the stop (a reused
    /// number) is never signalled. The member's files stay unproven and
    /// uncleared, so the named first-use gap row is filed. When a pin
    /// with signal authority can be opened now, the checks read the
    /// pinned process and the signal goes through its pidfd, so the
    /// number cannot be reused between the check and the signal; only
    /// without one is the number signalled. (`PidPin::open` reads the
    /// start time just before it opens the pidfd: a reuse inside those
    /// microseconds would need a full pid wrap, and is not told apart.)
    pub(super) fn force_resume(
        &mut self,
        io: &mut dyn MemberStopIo,
        tgid: u32,
        stop_ns: u64,
        why: &str,
    ) {
        if process_gone(tgid) {
            let _ = io.withdraw(tgid);
            self.member_stops.stats.departed = self.member_stops.stats.departed.saturating_add(1);
            return;
        }
        let pin = self
            .open_member_pin(tgid)
            .ok()
            .filter(|pin| pin.probe_signal_authority().is_ok());
        let start = match pin.as_ref().and_then(crate::process::PidPin::start_time) {
            Some(start) => Ok(start),
            None => crate::process::process_start_time(tgid),
        };
        // Born within a tick of the stop is the stopped member. Where there
        // is nothing to compare (no start time, no stop instant, no clock),
        // whether it is in the run tree decides.
        let original = match start.ok().map(|start| there_at(start, At::Record(stop_ns))) {
            Some(There::Yes | There::CannotTell(Unsure::Close)) => true,
            Some(There::BornLater) => false,
            Some(There::CannotTell(Unsure::Incomparable)) | None => {
                io.tgid_in_run_tree(tgid) != Ok(false)
            }
        };
        if !original {
            let _ = io.withdraw(tgid);
            self.member_stops.stats.not_members =
                self.member_stops.stats.not_members.saturating_add(1);
            return;
        }
        let sent = Self::withdraw_and_send(io, tgid, || match &pin {
            Some(pin) => pin
                .send_signal(libc::SIGCONT)
                .map_err(|error| (matches!(pin.original_exited(), Ok(true)), error)),
            None => signal_by_number(tgid).map_err(|error| {
                let gone = error.raw_os_error() == Some(libc::ESRCH);
                (gone, error.to_string())
            }),
        });
        match sent {
            Ok(()) => {}
            Err((true, _)) => {
                self.member_stops.stats.departed =
                    self.member_stops.stats.departed.saturating_add(1);
                return;
            }
            Err((false, error)) => {
                self.keep_for_retry(tgid, stop_ns, &format!("forced resume refused: {error}"));
                return;
            }
        }
        self.member_stops.stats.forced_resumes =
            self.member_stops.stats.forced_resumes.saturating_add(1);
        self.note_went_on_unhooked(tgid);
        self.mark_partial(
            crate::render::LEARNED_SKIP_SUBJECT,
            crate::report_reasons::LEARNED_FIRST_RUN_REASON,
        );
        if crate::run::capture_diagnostics_on() {
            eprintln!("p11scope: stopped run member {tgid} resumed at its bound ({why})");
        }
    }

    /// Leaves a stopped member's row in place for the next pass, counted.
    pub(super) fn keep_for_retry(&mut self, tgid: u32, since_ns: u64, why: &str) {
        self.member_stops.stats.resume_unavailable =
            self.member_stops.stats.resume_unavailable.saturating_add(1);
        if self.member_stops.retrying.len() < MEMBER_STOP_RETRY_CAP {
            self.member_stops.retrying.insert(tgid, since_ns);
        }
        if crate::run::capture_diagnostics_on() {
            eprintln!("p11scope: stopped run member {tgid} kept for a retry: {why}");
        }
    }

    /// Where a hold stands: its member left, its providers are attached,
    /// or a staging was refused. `ends`: it goes on now, whatever is missing.
    pub(super) fn hold_state(
        &self,
        held: &HeldMember,
        session: &dyn EngineSession,
        ends: bool,
    ) -> HoldState {
        // An unreadable exit state is not a departure: a departed member
        // is withdrawn without a resume, so doubt must resume.
        let departed = held.pin.original_exited().unwrap_or(false);
        // A refused staging settles without probes: never "attached". A
        // rejected staging key refuses too: no slot ever builds under a
        // rejected key, so the hold's attach is impossible (never at the
        // bound). That refusal takes precedence over attached on purpose
        // (fail-closed over-refusal): the shape needs a committed or
        // pending key rejection to land after its slots attached within
        // one pass, and then the hold ends refused with the first-use
        // row instead of risking unobserved first calls. Trial-only
        // rejections never reach this bool. A superseded key refuses
        // only while its provider is not attached: once probes are
        // really live the hold ends attached instead of ending refused
        // forever over a timestamp rotation.
        let hard_refused = held.providers.iter().any(|identity| {
            self.member_stops.refused.contains(&as_refused(identity))
                || self.stop_staged_key_rejected(&identity.id())
        });
        // Attached means real session attach stamps, never scheduling
        // flags: a deferred, refused or no-link apply can clear those
        // without one probe live. Evaluated only when no hard refusal
        // already settled the hold.
        let attached_now = !hard_refused
            && held.providers.iter().all(|identity| {
                !self.learn.is_queued(&identity.id())
                    && !self.table_of_file_is_awaited(&identity.id(), ends)
                    && self.provider_object_attached(&identity.id(), session)
            });
        // Per identity: a superseded provider refuses only while that
        // provider itself has no live probe. Another provider still
        // pending, or a queued learned retry of this one, never turns an
        // attached superseded provider into a refusal.
        let refused = hard_refused
            || held.providers.iter().any(|identity| {
                self.stop_staged_key_superseded(&identity.id())
                    && !self.provider_object_attached(&identity.id(), session)
            });
        let attached = !refused && attached_now;
        HoldState {
            departed,
            attached,
            refused,
        }
    }

    /// Whether the function table in the provider file itself is still
    /// searched, or found but not hooked. The exported functions are hooked
    /// before that, and a program can use the library without any of them.
    /// Where every function is exported, a search that is not done when the
    /// hold `ends` has cost nothing yet.
    pub(super) fn table_of_file_is_awaited(&self, identity: &FileId, ends: bool) -> bool {
        let key = self.member_stops.staged_keys.get(identity);
        key.is_some_and(|key| {
            (self.learn.is_searched(*key) && !(ends && self.exports_every_function(*key)))
                || (self.learn.has_unapplied() && !self.table_of_file_is_planned(*key))
        })
    }

    /// The program goes on although not every one of these has its hooks.
    fn note_early_use(&mut self, providers: &[OpenedAs], session: &dyn EngineSession) {
        for stamp in providers {
            let id = stamp.id();
            if (self.table_of_file_is_awaited(&id, true)
                || !self.provider_object_attached(&id, session))
                && let Some(key) = self.member_stops.staged_keys.get(&id)
            {
                self.publish.note_used_early(*key, id.kernel);
            }
        }
    }

    /// Whether a program is stopped now until this file is hooked.
    pub(in crate::discovery::engine) fn a_stopped_program_waits_for(&self, key: ObjectKey) -> bool {
        let stops = &self.member_stops;
        let mut waited_for = stops.held.values().flat_map(|held| &held.providers);
        waited_for.any(|stamp| stops.staged_keys.get(&stamp.id()) == Some(&key))
    }

    /// The program goes on. Its getter can hand out another table than the one
    /// in the file, or the file has none, so the table of a provider is owed
    /// until a program is seen receiving it, and the report names what that
    /// can have cost. Where every function is exported it costs nothing,
    /// unless the search finds a table that leads to others.
    fn owe_unread_tables(&mut self, tgid: u32, providers: &[OpenedAs]) {
        for stamp in providers {
            let Some(key) = self.member_stops.staged_keys.get(&stamp.id()) else {
                continue;
            };
            let key = *key;
            if self.exports_every_function(key) {
                self.learn.note_late_search(key);
            } else if self.learn.is_searched(key) {
                self.name_unread_table(key);
            } else {
                self.owe_table(key, stamp.stamp.numbers(), &BTreeSet::from([tgid]));
            }
        }
    }

    /// Whether a stop-staged identity's maps key has been rejected since
    /// its staging: no slot ever builds under a rejected key (the bind
    /// drops every module under it), so a hold on it can never attach
    /// and ends refused. Committed rejections refuse, and so do the
    /// engine's pending (uncommitted, non-trial) ones — a stalled
    /// candidate pipeline that never commits still proves the attach
    /// impossible. Trial builds restore the pending set, so a
    /// trial-only rejection never refuses. Unrecorded identities
    /// (never staged, or past the cap) keep the bound backstop.
    pub(super) fn stop_staged_key_rejected(&self, identity: &FileId) -> bool {
        self.member_stops
            .staged_keys
            .get(identity)
            .is_some_and(|key| {
                self.publish.pinned().rejects(*key) || self.retire.rejected_keys().contains(key)
            })
    }

    /// Whether a stop-staged identity's maps key has been superseded
    /// since its staging (a same-file generation rotation re-proved the
    /// staged object's pin in place). The rotated object can still
    /// attach, but not within the hold's 1 s bound reliably under churn:
    /// a hold on it ends refused while that provider has no live probe,
    /// with its first-use row, instead of riding the bound. Reads the
    /// committed markers plus the bind-harvested pending set, so
    /// supersedes that never commit (a stalled candidate pipeline)
    /// still refuse. Unrecorded identities keep the bound backstop.
    pub(super) fn stop_staged_key_superseded(&self, identity: &FileId) -> bool {
        self.member_stops
            .staged_keys
            .get(identity)
            .is_some_and(|key| {
                self.publish.pinned().supersedes(*key)
                    || self.retire.superseded_keys().contains(key)
            })
    }

    /// Whether the provider file `identity` is
    /// attached: the plan holds at least one active slot on a pinned object
    /// of that file, and every such slot carries a real attach-complete
    /// stamp from the session (current, or its attach key's first) and is
    /// covered by a live session link (a stamp outlives a detach). Where the
    /// kernel named the file, one such object is enough: a scan finds the file
    /// from before a change in the layer below, as another object.
    pub(super) fn provider_object_attached(
        &self,
        identity: &FileId,
        session: &dyn EngineSession,
    ) -> bool {
        // The objects of the file, with whether all their slots are hooked.
        let mut objects: BTreeMap<crate::discovery::identity::PinnedObjectId, Option<bool>> =
            BTreeMap::new();
        for slot in self
            .publish
            .plan()
            .slots
            .iter()
            .filter(|slot| self.publish.plan().is_active(slot.index))
        {
            let of_file = objects.entry(slot.object).or_insert_with(|| {
                let same = self.publish.pinned().is_file(slot.object, identity);
                same.then_some(true)
            });
            let Some(hooked) = of_file else {
                continue;
            };
            let stamped = session.slot_attached_at(slot.index).is_some()
                || session
                    .key_first_attach(crate::plan::AttachKey::of(slot))
                    .is_some();
            *hooked &= stamped && session.has_slot_link(slot.index);
        }
        let mut objects = objects.into_values().flatten();
        if identity.kernel.is_some() {
            objects.any(|hooked| hooked)
        } else {
            objects
                .next()
                .is_some_and(|first| first && objects.all(|hooked| hooked))
        }
    }

    /// The watchdog was lost: no new stops, and every held and pending
    /// member resumes now, accounted like a hold's end. A member resumed
    /// before its provider attached files the named first-use row (its
    /// staging, marked stop-staged, would otherwise stage silently). A
    /// member whose resume cannot be sent, or that cannot be pinned or
    /// verified, gets the start-time guarded forced resume at once: with
    /// no watchdog and no further stops, nothing else would bound it.
    pub(super) fn release_after_guard_loss(
        &mut self,
        io: &mut dyn MemberStopIo,
        session: &dyn EngineSession,
        now_ns: Option<u64>,
    ) {
        self.end_kernel_stops(io);
        let held = std::mem::take(&mut self.member_stops.held);
        for (tgid, member) in held {
            let HoldState {
                departed,
                attached,
                refused,
            } = self.hold_state(&member, session, true);
            // As in `resolve_member_holds`: a departed hold clears its
            // providers only when attached; every other end files the row
            // (or is attached), so clearing is safe there.
            if !departed || attached {
                for key in &member.files {
                    self.clear_member_file(io, *key);
                }
            }
            if departed {
                // A cleared file stops nobody again, so its table is owed now.
                if attached {
                    self.owe_unread_tables(tgid, &member.providers);
                }
                let _ = io.withdraw(tgid);
                self.member_stops.stats.departed =
                    self.member_stops.stats.departed.saturating_add(1);
                continue;
            }
            self.owe_unread_tables(tgid, &member.providers);
            if !attached {
                self.note_early_use(&member.providers, session);
            }
            if !Self::resume_member(io, &member.pin) {
                self.force_resume(io, tgid, member.since_ns, "watchdog lost");
                continue;
            }
            if attached {
                self.note_attached_resume(member.since_ns);
            } else if refused {
                self.member_stops.stats.refused_resumes =
                    self.member_stops.stats.refused_resumes.saturating_add(1);
                self.note_first_use_gap(tgid, "its staging was refused");
            } else {
                self.member_stops.stats.lost_guard_resumes =
                    self.member_stops.stats.lost_guard_resumes.saturating_add(1);
                self.note_first_use_gap(tgid, "watchdog lost");
            }
        }
        if self.stop_staged_unattached(session) {
            // The hook is off from here on: no later mapper of a provider a
            // stop staged is stopped and held for its attach, and that
            // staging's own row is suppressed (`stop_staged`).
            self.mark_partial(
                crate::render::LEARNED_SKIP_SUBJECT,
                crate::report_reasons::LEARNED_FIRST_RUN_REASON,
            );
            if crate::run::capture_diagnostics_on() {
                eprintln!("p11scope: member-stop watchdog lost before a staged provider attached");
            }
        }
        self.drain_after_guard_loss(io, now_ns);
    }

    /// Whether a provider identity a stop staged may still be unattached:
    /// its staging is still queued, a staging is still unapplied, or the
    /// session holds no real attach stamp and link for its slots (doubt
    /// counts as unattached).
    pub(super) fn stop_staged_unattached(&self, session: &dyn EngineSession) -> bool {
        let staged = &self.member_stops.stop_staged;
        !staged.is_empty()
            && (self.learn.has_unapplied()
                || staged.iter().any(|identity| {
                    self.learn.is_queued(identity)
                        || !self.provider_object_attached(identity, session)
                }))
    }

    /// Resumes every pending row after the watchdog loss, on every pass:
    /// the hook is detached, so any row still present (an invocation that
    /// passed its active check before the detach, a refused forced
    /// resume, an unreadable table) is owed a resume, and no watchdog is
    /// left to give it.
    pub(super) fn drain_after_guard_loss(
        &mut self,
        io: &mut dyn MemberStopIo,
        now_ns: Option<u64>,
    ) {
        let Ok(pending) = io.pending() else {
            // Unreadable: retried on the next pass.
            return;
        };
        let owed: BTreeMap<u32, u64> = std::mem::take(&mut self.member_stops.retrying);
        let now_ns = now_ns.unwrap_or(0);
        for (tgid, stop) in pending {
            let since_ns = stop_since(&stop, owed.get(&tgid).copied(), now_ns);
            self.resume_pending_after_guard_loss(io, tgid, since_ns);
        }
    }

    pub(super) fn resume_pending_after_guard_loss(
        &mut self,
        io: &mut dyn MemberStopIo,
        tgid: u32,
        since_ns: u64,
    ) {
        let pin = match self.open_member_pin(tgid) {
            Ok(pin) => pin,
            Err(_) if process_gone(tgid) => {
                let _ = io.withdraw(tgid);
                self.member_stops.stats.departed =
                    self.member_stops.stats.departed.saturating_add(1);
                return;
            }
            Err(_) => {
                self.force_resume(io, tgid, since_ns, "watchdog lost; not pinnable");
                return;
            }
        };
        let moved_out = match io.is_run_member(&pin) {
            Ok(true) => false,
            Ok(false) if stopped_member_moved_out(&pin, since_ns) => true,
            Ok(false) => {
                let _ = io.withdraw(tgid);
                self.member_stops.stats.not_members =
                    self.member_stops.stats.not_members.saturating_add(1);
                return;
            }
            Err(_) => {
                self.force_resume(io, tgid, since_ns, "watchdog lost; membership unverified");
                return;
            }
        };
        self.settle_member(&pin);
        if !Self::resume_member(io, &pin) {
            self.force_resume(io, tgid, since_ns, "watchdog lost; no signal authority");
            return;
        }
        // Its stopping file was never proven: the named gap.
        if moved_out {
            self.member_stops.stats.moved_out_resumes =
                self.member_stops.stats.moved_out_resumes.saturating_add(1);
        } else {
            self.member_stops.stats.lost_guard_resumes =
                self.member_stops.stats.lost_guard_resumes.saturating_add(1);
        }
        self.note_first_use_gap(tgid, "watchdog lost");
    }

    /// Ends every hold whose providers are attached, whose member left,
    /// or whose bound passed.
    pub(super) fn resolve_member_holds(
        &mut self,
        io: &mut dyn MemberStopIo,
        session: &dyn EngineSession,
        now_ns: u64,
    ) {
        let tgids: Vec<u32> = self.member_stops.held.keys().copied().collect();
        for tgid in tgids {
            let Some(held) = self.member_stops.held.get(&tgid) else {
                continue;
            };
            let expired = now_ns.saturating_sub(held.since_ns) >= MEMBER_STOP_HOLD_NS;
            let HoldState {
                departed,
                attached,
                refused,
            } = self.hold_state(held, session, expired);
            if !(departed || attached || refused || expired) {
                continue;
            }
            let held = self.member_stops.held.remove(&tgid).expect("held member");
            if departed {
                // Its providers stay uncleared unless attached: the next
                // mapper of an unattached one is then stopped and held
                // (or files the row) instead of running it unprotected,
                // with the staging's row suppressed by `stop_staged`.
                if attached {
                    for key in &held.files {
                        self.clear_member_file(io, *key);
                    }
                    // A cleared file stops nobody again.
                    self.owe_unread_tables(tgid, &held.providers);
                }
                let _ = io.withdraw(tgid);
                self.member_stops.stats.departed =
                    self.member_stops.stats.departed.saturating_add(1);
                continue;
            }
            // Attached, refused or expired: a refused or expired end files
            // the row below, so the provider may be cleared.
            for key in &held.files {
                self.clear_member_file(io, *key);
            }
            if !attached {
                self.note_unhooked_files(held.providers.iter().map(OpenedAs::id));
            }
            self.resume_or_retry(io, &held.pin, held.since_ns);
            self.owe_unread_tables(tgid, &held.providers);
            if !attached {
                self.note_early_use(&held.providers, session);
            }
            if attached {
                self.note_attached_resume(held.since_ns);
            } else if refused {
                // The refusal row names the provider; the first-use row
                // says its calls (from this member on) may be missed.
                self.note_went_on_unhooked(tgid);
                self.member_stops.stats.refused_resumes =
                    self.member_stops.stats.refused_resumes.saturating_add(1);
                self.mark_partial(
                    crate::render::LEARNED_SKIP_SUBJECT,
                    crate::report_reasons::LEARNED_FIRST_RUN_REASON,
                );
            } else {
                // The member runs before its provider's probes: its first
                // calls may go unobserved, the same named first-use row a
                // learned file without a stop files.
                self.note_unattached_resume(tgid);
            }
        }
    }

    /// Stops the kernel refused (table full, signal refused, identity
    /// unread) let their members run unprotected, possibly a provider
    /// another member's stop staged without its row: one deduped
    /// first-use row discloses them (over-reporting is the safe
    /// direction). An unreadable counter is doubt, and files it too.
    pub(super) fn note_kernel_stop_refusals(&mut self, io: &mut dyn MemberStopIo) {
        // Read after the grace-period wait: a refusal by an invocation in
        // flight at the deactivation counts.
        let refused = io.counters().map_or(1, |counts| {
            counts[1]
                .saturating_add(counts[2])
                .saturating_add(counts[3])
        });
        if refused > 0 {
            self.mark_partial(
                crate::render::LEARNED_SKIP_SUBJECT,
                crate::report_reasons::LEARNED_FIRST_RUN_REASON,
            );
        }
    }

    /// Ends the kernel half's stops before a release reads anything: no
    /// new stop, then the wait for hook invocations already running (the
    /// detach does not wait for them), then the refusal counters.
    pub(super) fn end_kernel_stops(&mut self, io: &mut dyn MemberStopIo) {
        // A failed deactivation leaves `active` unproven: a call still
        // before its RCU read section is covered only by that write.
        let deactivated = io.deactivate().is_ok();
        self.member_stops.unsettled = !io.quiesce() || !deactivated;
        if self.member_stops.unsettled && crate::run::capture_diagnostics_on() {
            eprintln!(
                "p11scope: no grace period proven after the member-stop deactivation; \
                 each member's maps are read before its resume"
            );
        }
        self.note_kernel_stop_refusals(io);
    }

    /// Without a proven grace period, waits out a hook invocation still
    /// inside this member's mapping before its resume. The hook runs
    /// under the member's `mmap_lock`, held for writing by the mapping,
    /// and a maps read takes it: the read returns only after that
    /// invocation has inserted its row and sent its stop, so the resume
    /// that follows is the last signal. The deadline is checked between
    /// reads only: a read blocked on that lock (behind a fault the member
    /// cannot finish) waits with it. A failed read resumes without the
    /// wait.
    pub(super) fn settle_member(&mut self, pin: &crate::process::PidPin) {
        if !self.member_stops.unsettled {
            return;
        }
        let deadline = crate::clock::now() + self.member_budget();
        let _ = pin
            .open_proc_dir()
            .and_then(|proc| proc.read_maps(deadline, MEMBER_STOP_MAPS_BYTES));
        self.member_stops.stats.unsettled_reads =
            self.member_stops.stats.unsettled_reads.saturating_add(1);
    }

    /// Capture end: no new stops, every held or pending member resumes.
    /// Pending rows the service never took resume too.
    pub(crate) fn release_member_stops(&mut self, io: &mut dyn MemberStopIo) {
        self.end_kernel_stops(io);
        // A resume that cannot be sent keeps its row: the hooks' own
        // release and the watchdog still resume that member. A held
        // member's stop completed before its intake read its maps.
        let held = std::mem::take(&mut self.member_stops.held);
        for (_, member) in held {
            Self::resume_member(io, &member.pin);
        }
        self.resume_pending_at_release(io);
        if self.member_stops.unsettled {
            // A row inserted after that scan by an invocation the
            // unproven wait did not cover: on one CPU it runs only once
            // this thread blocks. The hooks' own release then ends the
            // watchdog by its sweep, which bounds a stop landing later.
            crate::clock::sleep(MEMBER_STOP_RESCAN_DELAY);
            self.resume_pending_at_release(io);
        }
        if crate::run::capture_diagnostics_on() {
            let stats = self.member_stops.stats;
            let kernel = io.counters().unwrap_or_default();
            eprintln!(
                "p11scope: run member stops: {} stopped, {} files cleared, {} provider holds, \
                 {} resumed attached ({} after the limit), {} resumed at bound, {} resumed refused, \
                 {} unreadable, {} departed, \
                 {} not members, {} kept for a retry, {} resumed unverified at bound, \
                 {} moved out and resumed, {} resumed unproven, \
                 {} resumed at watchdog loss, {} staged identities over the cap, \
                 {} refused identities over the cap, \
                 {} resumed with a FUSE-backed file, {} settled by a maps read; \
                 kernel requested {}, table full {}, signal refused {}, identity unread {}",
                stats.stopped,
                stats.cleared_files,
                stats.provider_holds,
                stats.attached_resumes,
                stats.attached_late,
                stats.timed_out,
                stats.refused_resumes,
                stats.unreadable,
                stats.departed,
                stats.not_members,
                stats.resume_unavailable,
                stats.forced_resumes,
                stats.moved_out_resumes,
                stats.unproven_resumes,
                stats.lost_guard_resumes,
                stats.stop_staged_overflow,
                stats.refused_overflow,
                stats.fuse_resumes,
                stats.unsettled_reads,
                kernel[0],
                kernel[1],
                kernel[2],
                kernel[3],
            );
        }
    }

    /// Resumes every pending row at capture end (one table scan). After a
    /// lost watchdog nothing else bounds a stop, so every row goes through
    /// the loss drain: an unpinnable, unverified or unsignalable member
    /// gets the start-time guarded forced resume.
    pub(super) fn resume_pending_at_release(&mut self, io: &mut dyn MemberStopIo) {
        if self.member_stops.disabled {
            self.drain_after_guard_loss(io, crate::attach::monotonic_ns());
            return;
        }
        for (tgid, stop) in io.pending().unwrap_or_default() {
            let Ok(pin) = crate::process::PidPin::open(tgid) else {
                // Gone: nothing is stopped, and a row left behind would
                // make the hooks' release hand a normal end to the
                // watchdog's sweep.
                if process_gone(tgid) {
                    let _ = io.withdraw(tgid);
                }
                continue;
            };
            match io.is_run_member(&pin) {
                Ok(true) => {
                    self.settle_member(&pin);
                    Self::resume_member(io, &pin);
                }
                Ok(false) if stopped_member_moved_out(&pin, stop.hook_ts_ns) => {
                    self.settle_member(&pin);
                    Self::resume_member(io, &pin);
                }
                Ok(false) => {
                    let _ = io.withdraw(tgid);
                }
                // Unreadable membership: the live watchdog's sweep bounds
                // the stop.
                Err(_) => {}
            }
        }
    }
}
