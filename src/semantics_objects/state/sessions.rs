//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/semantics_objects/state.rs

use super::*;

impl ModelState {
    pub(super) fn resolve_session(
        &mut self,
        token: CallToken,
        call: &PendingCall,
        outcome: Outcome,
        effects: &mut ObjectEffects,
    ) -> SessionRes {
        if let Some(s) = call.snapshot.session {
            if self.sessions[&s].state == SessionState::Live {
                return SessionRes::Live(s);
            }
            if outcome.success_like() {
                self.unresolved(effects, token, ObjectGap::StaleOrigin);
            }
            return SessionRes::Unknown(self.sessions[&s].scope);
        }
        match call.session {
            HandleInput::Absent => SessionRes::NoSession,
            HandleInput::Unreadable => {
                if outcome.success_like() {
                    self.unresolved(effects, token, ObjectGap::UnprovenSession);
                }
                SessionRes::Unknown(SlotScope::Unknown)
            }
            HandleInput::Value(h) => {
                if !outcome.success_like() {
                    return SessionRes::Unknown(SlotScope::Unknown);
                }
                if self.domains[&call.domain].live_sessions.contains_key(&h) {
                    // Bound after this call's entry: no retroactive join.
                    self.unresolved(effects, token, ObjectGap::StaleOrigin);
                    return SessionRes::Unknown(SlotScope::Unknown);
                }
                match self.alloc_session(
                    call.domain,
                    h,
                    SessionOrigin::FirstObserved,
                    SlotScope::Unknown,
                ) {
                    Ok(s) => {
                        effects.push(ObjectEffect::SessionFirstObserved {
                            call: token,
                            session: s,
                        });
                        SessionRes::Live(s)
                    }
                    Err(reason) => {
                        self.unresolved(effects, token, reason);
                        SessionRes::Unknown(SlotScope::Unknown)
                    }
                }
            }
        }
    }

    /// Whether `inner` ran strictly inside `outer` on one native
    /// thread: a later begin, an earlier end (an open outer's
    /// eventual end cut exceeds every current cut), the same session
    /// handle, and every known thread identity equal (the inner
    /// begin/end plus the outer begin, plus the outer end when
    /// known). The outer thread was alive from its begin until past
    /// the inner end, so equal native thread ids prove one thread
    /// (no tid-reuse gap). Anything unproven — another thread, a
    /// migrated return, partial overlap, an unknown end — answers
    /// false and keeps the conservative overlap shape.
    pub(super) fn strictly_nested_same_thread(inner: &PendingCall, outer: &PendingCall) -> bool {
        let Some(inner_completion) = inner.completion.as_ref() else {
            return false;
        };
        // Defense in depth (R3, RVS review idea): a zero pid or tid
        // half never nests. Unreachable in production — the journal
        // refuses zero halves at admission — but the model proof then
        // stands alone instead of relying on an admission-layer
        // invariant two files away.
        let live = |thread: u64| thread as u32 != 0 && thread >> 32 != 0;
        if !live(inner.begin_thread)
            || !live(inner_completion.end_thread)
            || !live(outer.begin_thread)
            || outer
                .completion
                .as_ref()
                .is_some_and(|outer_completion| !live(outer_completion.end_thread))
        {
            return false;
        }
        if inner.begin <= outer.begin {
            return false;
        }
        if outer
            .end_cut()
            .is_some_and(|outer_end| inner_completion.cut >= outer_end)
        {
            return false;
        }
        match (inner.session_handle(), outer.session_handle()) {
            (Some(a), Some(b)) if a == b => {}
            _ => return false,
        }
        if inner.begin_thread != inner_completion.end_thread {
            return false;
        }
        if inner.begin_thread != outer.begin_thread {
            return false;
        }
        if outer
            .completion
            .as_ref()
            .is_some_and(|outer_completion| outer_completion.end_thread != outer.begin_thread)
        {
            return false;
        }
        true
    }

    /// Overlapping calls (with known outcomes, guaranteed by the watermark)
    /// that may alter what this call's joins rely on. Neutral calls take
    /// no part as either side: they apply no joins to protect, and they
    /// apply no object effect that could alter another call's joins.
    /// Their overlap participation is cut ordering (the watermark), which
    /// the settlement path already enforces.
    pub(super) fn interference(&self, token: CallToken) -> (Option<ObjectGap>, bool) {
        let x = &self.pending[&token];
        if x.kind == CallKind::Neutral {
            return (None, false);
        }
        let Some(x_end) = x.end_cut() else {
            return (None, false);
        };
        // Controller ruling v080-nss-ec-double R2 (2026-11-21):
        // same-thread nested re-entry names its own gap before any
        // other overlap is considered, so the classification never
        // depends on pair order. A call strictly inside another open
        // non-neutral call on the same session and thread withholds its
        // inner key join under the precise reason; H9 routes its terminal
        // to the `same_thread_nested` unknown row. The metadata flag is
        // unread downstream whenever interference is `Some` (every
        // consumer early-returns on the gap), so `false` is exact.
        // One per-call domain scan: the pending set is collected once
        // and shared by this pre-scan and the main overlap loop below
        // instead of collecting the same Vec twice per settled call.
        let domain = self.domain_calls(x.domain);
        let nested = domain.iter().copied().any(|token_y| {
            if token_y == token {
                return false;
            }
            let y = &self.pending[&token_y];
            !y.fenced && y.kind != CallKind::Neutral && Self::strictly_nested_same_thread(x, y)
        });
        if nested {
            return (Some(ObjectGap::SameThreadNested), false);
        }
        let x_scope = self.session_scope(x.snapshot.session);
        let x_views: Vec<&ViewRecord> = x
            .snapshot
            .inputs
            .iter()
            .filter_map(|o| match o {
                OriginState::Settled(id) => self.objects.get(id),
                _ => None,
            })
            .collect();
        let x_deferred = x
            .snapshot
            .inputs
            .iter()
            .any(|o| matches!(o, OriginState::Deferred));
        let x_action = x.action();
        let joins_objects = x_action.is_some_and(|a| a != ObjectAction::Destroy);
        let x_outputs = if x.is_creation() {
            x.known_outputs()
        } else {
            None
        };
        let mut metadata = false;
        for token_y in domain {
            if token_y == token {
                continue;
            }
            let y = &self.pending[&token_y];
            if y.fenced
                || (self.belongs_to_earlier_run(y) && !y.is_finalize())
                || y.begin >= x_end
                || y.end_cut().is_some_and(|end| end <= x.begin)
            {
                continue;
            }
            if y.kind == CallKind::Neutral {
                continue;
            }
            if let (Some(a), Some(b)) = (x.session_handle(), y.session_handle())
                && a == b
            {
                // Controller ruling v080-nss-ec-double R2
                // (2026-11-21; renamed neutral in R3): a same-thread
                // strictly-nested inner call runs entirely inside
                // this call on one thread — no concurrent
                // interleaving with this call's joins from another
                // thread — so the outer call ignores it and the
                // nested pair alone does not obstruct otherwise
                // provable outer outputs. (The inner call itself
                // returned `SameThreadNested` from the pre-scan
                // above; its issuer is never proven.) Cross-thread
                // or otherwise unprovable overlap keeps the
                // conservative gap.
                if Self::strictly_nested_same_thread(y, x) {
                    continue;
                }
                return (Some(ObjectGap::SameSessionOverlap), metadata);
            }
            if !joins_objects {
                continue;
            }
            let y_outcome = y.outcome();
            if y_outcome.is_some_and(|o| !o.may_affect()) {
                continue;
            }
            let y_scope = match y.kind {
                CallKind::Lifecycle(lifecycle::CLOSE_ALL_SESSIONS) => y.scope,
                _ => self.session_scope(y.snapshot.session),
            };
            let compatible = x_scope.compatible(y_scope);
            let y_ok = y_outcome == Some(Outcome::Ok);
            match y.kind {
                CallKind::Lifecycle(lifecycle::FINALIZE) => {
                    return (Some(ObjectGap::OverlapUncertain), metadata);
                }
                CallKind::Lifecycle(lifecycle::CLOSE_ALL_SESSIONS | lifecycle::LOGOUT)
                    if compatible =>
                {
                    return (Some(ObjectGap::OverlapUncertain), metadata);
                }
                CallKind::Lifecycle(lifecycle::CLOSE_SESSION) if compatible => {
                    let exempt = y_ok
                        && x_action != Some(ObjectAction::Find)
                        && !x_deferred
                        && x_views
                            .iter()
                            .all(|v| v.token_true() || v.creator == Some(v.session));
                    if !exempt {
                        return (Some(ObjectGap::OverlapUncertain), metadata);
                    }
                }
                CallKind::Object(ObjectAction::Destroy) if compatible => {
                    let target = match y.snapshot.inputs[0] {
                        OriginState::Settled(id) => self.objects.get(&id).filter(|t| t.created()),
                        _ => None,
                    };
                    let exempt = y_ok
                        && x_action != Some(ObjectAction::Find)
                        && !x_deferred
                        && target.is_some()
                        && x_views.iter().all(|v| v.created());
                    if !exempt {
                        return (Some(ObjectGap::OverlapUncertain), metadata);
                    }
                }
                CallKind::Object(ObjectAction::SetAttributes)
                    if compatible && x_action == Some(ObjectAction::GetAttributes) =>
                {
                    metadata = true;
                }
                CallKind::Object(action)
                    if compatible && creation_family(action).is_some() && x.is_creation() =>
                {
                    match (y.known_outputs(), &x_outputs) {
                        (Some(y_out), Some(x_out)) => {
                            if y_out.iter().any(|h| x_out.contains(h)) {
                                return (Some(ObjectGap::OutputCollision), metadata);
                            }
                        }
                        (None, _) => return (Some(ObjectGap::OutputCollision), metadata),
                        (Some(_), None) => {}
                    }
                }
                _ => {}
            }
        }
        (None, metadata)
    }

    // -----------------------------------------------------------------------
    // allocation and bindings
    // -----------------------------------------------------------------------

    pub(super) fn alloc_session(
        &mut self,
        domain: ObjectDomain,
        handle: SessionHandle,
        origin: SessionOrigin,
        scope: SlotScope,
    ) -> Result<SessionIncarnation, ObjectGap> {
        if self.sessions.len() >= self.limits.session_records {
            self.prune_all();
        }
        let usage = self.instances.entry(domain.instance_key()).or_default();
        if usage.live_sessions >= self.limits.live_sessions_per_instance
            || self.sessions.len() >= self.limits.session_records
        {
            return Err(ObjectGap::SessionCapacity);
        }
        let Some(next) = self
            .next_session
            .checked_add(1)
            .filter(|n| *n <= self.limits.max_session_id)
        else {
            return Err(ObjectGap::IdExhausted);
        };
        self.next_session = next;
        let id = SessionIncarnation(next);
        usage.live_sessions += 1;
        self.sessions.insert(
            id,
            SessionRecord {
                domain,
                handle,
                origin,
                scope,
                state: SessionState::Live,
                views: 0,
            },
        );
        self.domains
            .get_mut(&domain)
            .expect("domain")
            .live_sessions
            .insert(handle, id);
        Ok(id)
    }

    /// Capacity check that first reclaims prunable records under pressure.
    pub(super) fn ensure_view_capacity(&mut self, domain: ObjectDomain) -> Result<(), ObjectGap> {
        if self.view_capacity(domain).is_err() {
            self.prune_all();
        }
        self.view_capacity(domain)
    }

    pub(super) fn view_capacity(&self, domain: ObjectDomain) -> Result<(), ObjectGap> {
        let usage = self
            .instances
            .get(&domain.instance_key())
            .copied()
            .unwrap_or_default();
        if usage.views >= self.limits.views_per_instance
            || self.objects.len() + self.tombstone_charges >= self.limits.object_records
        {
            return Err(ObjectGap::ObjectCapacity);
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn alloc_view(
        &mut self,
        domain: ObjectDomain,
        session: SessionIncarnation,
        handle: ObjectHandle,
        origin: ViewOrigin,
        birth: Birth,
        requested: [FieldState; METADATA_FIELDS],
        lifetime: Lifetime,
    ) -> Result<ObjectId, ObjectGap> {
        self.ensure_view_capacity(domain)?;
        let Some(next) = self
            .next_object
            .checked_add(1)
            .filter(|n| *n <= self.limits.max_object_id)
        else {
            return Err(ObjectGap::IdExhausted);
        };
        self.next_object = next;
        let id = ObjectId(next);
        let creator = matches!(origin, ViewOrigin::Created(_)).then_some(session);
        self.objects.insert(
            id,
            ViewRecord {
                domain,
                session,
                handle,
                origin,
                creator,
                birth,
                lifetime,
                attribution: Attribution::Valid,
                references: 0,
                key_uses: 0,
                key_retained: false,
                pair_mate: None,
                requested,
                established: [FieldState::Unknown; METADATA_FIELDS],
                established_source: [None; METADATA_FIELDS],
                queries: [QueryStatus::NotQueried; METADATA_FIELDS],
                creation_truncated: false,
                creation_seen: [false; METADATA_FIELDS],
                creation_template_seen: false,
                creation_partly_read: false,
                keypair_private: false,
                creation_expects_curve_params: false,
            },
        );
        self.instances
            .entry(domain.instance_key())
            .or_default()
            .views += 1;
        if let Some(record) = self.sessions.get_mut(&session) {
            record.views += 1;
        }
        if lifetime == Lifetime::Live {
            self.set_binding(domain, session, handle, Some(Binding::View(id)));
        } else {
            self.mark_retired(id, domain);
        }
        Ok(id)
    }

    /// Replace one binding. Clearing a tombstone never refunds its charge
    /// directly: the charge is queued and refunded only by pruning.
    pub(super) fn set_binding(
        &mut self,
        domain: ObjectDomain,
        session: SessionIncarnation,
        handle: ObjectHandle,
        binding: Option<Binding>,
    ) {
        let state = self.domains.get_mut(&domain).expect("domain");
        let old = match binding {
            Some(b) => state.bindings.insert((session, handle), b),
            None => state.bindings.remove(&(session, handle)),
        };
        if old == Some(Binding::Tombstone) {
            self.tombstones -= 1;
            let at = self.position(domain);
            self.domains
                .get_mut(&domain)
                .expect("domain")
                .cleared_tombstones
                .push(at);
        }
        if binding == Some(Binding::Tombstone) {
            self.tombstones += 1;
            self.tombstone_charges += 1;
            self.instances
                .entry(domain.instance_key())
                .or_default()
                .views += 1;
        }
    }

    /// Fence a rejected result candidate. A tombstone consumes view budget
    /// while live; once cleared, its charge is refunded only by pruning
    /// after its clearing has settled. When it cannot be stored, joins
    /// through that handle in this session could no longer be refused, so
    /// the session itself ends uncertain (`ObjectCapacity`); an ended
    /// session produces no dependents, so refunds elsewhere cannot erase a
    /// needed fence.
    pub(super) fn tombstone(
        &mut self,
        domain: ObjectDomain,
        session: SessionIncarnation,
        handle: ObjectHandle,
        effects: &mut ObjectEffects,
    ) {
        if self
            .sessions
            .get(&session)
            .is_none_or(|r| r.state != SessionState::Live)
        {
            return;
        }
        if let Some(Binding::View(id)) = self.domains[&domain]
            .bindings
            .get(&(session, handle))
            .copied()
        {
            self.end_view(id, Lifetime::Retired(ObjectGap::OutputCollision), effects);
        }
        if self.ensure_view_capacity(domain).is_ok() {
            self.set_binding(domain, session, handle, Some(Binding::Tombstone));
        } else {
            self.set_binding(domain, session, handle, None);
            self.end_session_uncertain(session, ObjectGap::ObjectCapacity, effects);
        }
    }

    /// Retire a live session's own views and end it uncertain.
    pub(super) fn end_session_uncertain(
        &mut self,
        s: SessionIncarnation,
        reason: ObjectGap,
        effects: &mut ObjectEffects,
    ) {
        let Some(record) = self.sessions.get(&s) else {
            return;
        };
        if record.state != SessionState::Live {
            return;
        }
        let domain = record.domain;
        for (_, binding) in self.session_bindings(domain, s) {
            if let Binding::View(id) = binding {
                self.end_view(id, Lifetime::Retired(reason), effects);
            }
        }
        self.end_session(s, SessionEnd::Uncertain(reason), effects);
    }

    /// End every live session whose scope is compatible with `scope`;
    /// returns their handles.
    pub(super) fn end_scope_sessions(
        &mut self,
        domain: ObjectDomain,
        scope: SlotScope,
        reason: ObjectGap,
        effects: &mut ObjectEffects,
    ) -> Vec<SessionHandle> {
        let live: Vec<SessionIncarnation> = self.domains[&domain]
            .live_sessions
            .values()
            .copied()
            .collect();
        let mut handles = Vec::new();
        for s in live {
            let record = &self.sessions[&s];
            if !record.scope.compatible(scope) {
                continue;
            }
            handles.push(record.handle);
            self.end_session_uncertain(s, reason, effects);
        }
        handles
    }

    /// Retire every live view whose session scope is compatible with
    /// `scope`; sessions stay live.
    pub(super) fn retire_scope(
        &mut self,
        domain: ObjectDomain,
        scope: SlotScope,
        reason: ObjectGap,
        effects: &mut ObjectEffects,
    ) {
        for id in self.live_views(domain) {
            if self
                .session_scope(Some(self.objects[&id].session))
                .compatible(scope)
            {
                self.end_view(id, Lifetime::Retired(reason), effects);
            }
        }
    }

    /// The highest cut this domain has seen: a record ended now ended at or
    /// before it.
    pub(super) fn position(&self, domain: ObjectDomain) -> u64 {
        let state = &self.domains[&domain];
        let last = state.cuts.iter().next_back().copied();
        max_opt(max_opt(state.applied, state.covered), last).unwrap_or(0)
    }

    pub(super) fn mark_retired(&mut self, id: ObjectId, domain: ObjectDomain) {
        let at = self.position(domain);
        self.domains
            .get_mut(&domain)
            .expect("domain")
            .retired_views
            .push((id, at));
    }

    pub(super) fn prune_all(&mut self) {
        let domains: Vec<ObjectDomain> = self.domains.keys().copied().collect();
        for domain in domains {
            self.prune_records(domain);
        }
    }

    /// Bounded pruning (spec: "prune only after affected tickets
    /// settle/invalidate and the closed frontier excludes re-entry"). A
    /// retired view, ended session or cleared tombstone charge is removed and
    /// refunded only when replay has passed the position at which it ended,
    /// no unsettled ticket began at or before that position, no pending
    /// origin snapshot references it, and no key-history retention holds
    /// it. Live views, live sessions and live tombstones are never
    /// pruned. Every record of an ended domain is eligible. Pruning runs
    /// lazily, only under capacity pressure, so the projection keeps
    /// retired history until a budget needs the room. IDs are never reused.
    pub(super) fn prune_records(&mut self, domain: ObjectDomain) {
        let Some(state) = self.domains.get(&domain) else {
            return;
        };
        let ended = state.ended.is_some();
        let applied = state.applied;
        let mut blocker: Option<u64> = None;
        let mut views_ref: BTreeSet<ObjectId> = BTreeSet::new();
        let mut sessions_ref: BTreeSet<SessionIncarnation> = BTreeSet::new();
        for token in state.keys.values() {
            let call = &self.pending[token];
            if call.fenced {
                continue;
            }
            if !call.end_applied {
                blocker = Some(blocker.map_or(call.begin, |b| b.min(call.begin)));
            }
            if let Some(s) = call.snapshot.session {
                sessions_ref.insert(s);
            }
            for origin in call.snapshot.inputs {
                if let OriginState::Settled(id) = origin {
                    views_ref.insert(id);
                }
            }
        }
        let eligible =
            |at: u64| ended || (applied.is_some_and(|a| at <= a) && blocker.is_none_or(|b| at < b));
        let key = domain.instance_key();
        let state = self.domains.get_mut(&domain).expect("domain");
        let views = std::mem::take(&mut state.retired_views);
        let tombs = std::mem::take(&mut state.cleared_tombstones);
        let sessions = std::mem::take(&mut state.ended_sessions);

        let mut keep_views = Vec::new();
        for (id, at) in views {
            // A key-history retention holds the referent inline:
            // capacity pressure keeps the pinned original and the
            // newcomer refuses visibly (ObjectCapacity), never the
            // reverse.
            let key_retained = self.objects.get(&id).is_some_and(|view| view.key_retained);
            if !eligible(at) || views_ref.contains(&id) || key_retained {
                keep_views.push((id, at));
                continue;
            }
            if let Some(view) = self.objects.remove(&id) {
                if let Some(usage) = self.instances.get_mut(&key) {
                    usage.views = usage.views.saturating_sub(1);
                }
                if let Some(record) = self.sessions.get_mut(&view.session) {
                    record.views = record.views.saturating_sub(1);
                }
                self.pruned_objects = self.pruned_objects.saturating_add(1);
            }
        }
        let mut keep_tombs = Vec::new();
        for at in tombs {
            if !eligible(at) {
                keep_tombs.push(at);
                continue;
            }
            self.tombstone_charges = self.tombstone_charges.saturating_sub(1);
            if let Some(usage) = self.instances.get_mut(&key) {
                usage.views = usage.views.saturating_sub(1);
            }
            self.refunded_tombstones = self.refunded_tombstones.saturating_add(1);
        }
        let mut keep_sessions = Vec::new();
        for (s, at) in sessions {
            let Some(record) = self.sessions.get(&s) else {
                continue;
            };
            let removable = eligible(at)
                && !sessions_ref.contains(&s)
                && record.views == 0
                && record.state != SessionState::Live;
            if removable {
                self.sessions.remove(&s);
                self.pruned_sessions = self.pruned_sessions.saturating_add(1);
            } else {
                keep_sessions.push((s, at));
            }
        }
        let state = self.domains.get_mut(&domain).expect("domain");
        state.retired_views = keep_views;
        state.cleared_tombstones = keep_tombs;
        state.ended_sessions = keep_sessions;
    }

    /// End one live view's binding with a finite lifetime state.
    pub(super) fn end_view(
        &mut self,
        id: ObjectId,
        lifetime: Lifetime,
        effects: &mut ObjectEffects,
    ) {
        self.end_view_with(id, lifetime, effects, true);
    }

    /// End one live view; `mark_lost` scans the deferred tables for its
    /// frozen inputs at once (a bounded retirement instead applies the
    /// loss in its own per-origin pass). Returns whether the view ended.
    pub(super) fn end_view_with(
        &mut self,
        id: ObjectId,
        lifetime: Lifetime,
        effects: &mut ObjectEffects,
        mark_lost: bool,
    ) -> bool {
        let Some(view) = self.objects.get_mut(&id) else {
            return false;
        };
        // Seal bound (journal `SealEffectBound`): only a `Live` view ends,
        // and nothing makes a view `Live` again, so each view ends once.
        if view.lifetime != Lifetime::Live {
            return false;
        }
        view.lifetime = lifetime;
        let (domain, session, handle) = (view.domain, view.session, view.handle);
        self.mark_retired(id, domain);
        if mark_lost {
            self.mark_deferred_lost(id);
        }
        effects.push(match lifetime {
            Lifetime::Retired(reason) => ObjectEffect::Retired { object: id, reason },
            Lifetime::AccessEnded(reason) => ObjectEffect::AccessEnded { object: id, reason },
            Lifetime::Destroyed | Lifetime::Live => ObjectEffect::AccessEnded {
                object: id,
                reason: ObjectGap::SessionClosed,
            },
        });
        if self.domains[&domain].bindings.get(&(session, handle)) == Some(&Binding::View(id)) {
            self.set_binding(domain, session, handle, None);
        }
        true
    }

    pub(super) fn destroy_view(
        &mut self,
        call: CallToken,
        id: ObjectId,
        effects: &mut ObjectEffects,
    ) {
        let Some(view) = self.objects.get_mut(&id) else {
            return;
        };
        // Seal bound (journal `SealEffectBound`): as `end_view`.
        if view.lifetime != Lifetime::Live {
            return;
        }
        view.lifetime = Lifetime::Destroyed;
        let (domain, session, handle) = (view.domain, view.session, view.handle);
        self.mark_retired(id, domain);
        self.mark_deferred_lost(id);
        effects.push(ObjectEffect::Destroyed { call, object: id });
        if self.domains[&domain].bindings.get(&(session, handle)) == Some(&Binding::View(id)) {
            self.set_binding(domain, session, handle, None);
        }
    }

    pub(super) fn live_views(&self, domain: ObjectDomain) -> Vec<ObjectId> {
        self.domains[&domain]
            .bindings
            .values()
            .filter_map(|b| match b {
                Binding::View(id) => Some(*id),
                Binding::Tombstone => None,
            })
            .collect()
    }

    pub(super) fn session_bindings(
        &self,
        domain: ObjectDomain,
        session: SessionIncarnation,
    ) -> Vec<(ObjectHandle, Binding)> {
        let low = (session, ObjectHandle(0));
        let high = (session, ObjectHandle(u64::MAX));
        self.domains[&domain]
            .bindings
            .range(low..=high)
            .map(|((_, h), b)| (*h, *b))
            .collect()
    }

    pub(super) fn end_session(
        &mut self,
        s: SessionIncarnation,
        end: SessionEnd,
        effects: &mut ObjectEffects,
    ) {
        self.end_session_with(s, end, effects, true);
    }

    /// End one live session; `dispose_deferred` scans the deferred tables
    /// for its origins at once (a bounded retirement clears its bindings
    /// first and disposes its origins in its own per-origin pass, so the
    /// loop below finds nothing). Returns whether the session ended.
    pub(super) fn end_session_with(
        &mut self,
        s: SessionIncarnation,
        end: SessionEnd,
        effects: &mut ObjectEffects,
        dispose_deferred: bool,
    ) -> bool {
        let Some(record) = self.sessions.get_mut(&s) else {
            return false;
        };
        // Seal bound (journal `SealEffectBound`): only a `Live` session
        // ends, and only allocation makes a session `Live`.
        if record.state != SessionState::Live {
            return false;
        }
        record.state = match end {
            SessionEnd::Closed => SessionState::Closed,
            SessionEnd::Uncertain(reason) => SessionState::Ended(reason),
        };
        let (domain, handle) = (record.domain, record.handle);
        if dispose_deferred {
            self.dispose_session_deferred(s);
        }
        let at = self.position(domain);
        self.domains
            .get_mut(&domain)
            .expect("domain")
            .ended_sessions
            .push((s, at));
        effects.push(ObjectEffect::SessionEnded { session: s, end });
        // Remaining bindings (tombstones) end with the session.
        for (h, binding) in self.session_bindings(domain, s) {
            if let Binding::View(id) = binding {
                self.end_view(id, Lifetime::Retired(ObjectGap::SessionClosed), effects);
            }
            self.set_binding(domain, s, h, None);
        }
        let state = self.domains.get_mut(&domain).expect("domain");
        if state.live_sessions.get(&handle) == Some(&s) {
            state.live_sessions.remove(&handle);
        }
        if let Some(usage) = self.instances.get_mut(&domain.instance_key()) {
            usage.live_sessions -= 1;
        }
        true
    }
}
