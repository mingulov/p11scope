//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach/retire.rs

use super::*;

/// Native-owned terminal completion: the joined proof that a Session's
/// terminal sequence actually ran — joined producer detach, proven Q, a
/// backlog-free bounded terminal EVENTS drain and a completed
/// OBJECT_START scrub. Only [`Session::mint_native_completion`] mints one
/// (tests adjudicate explicit evidence through `from_joined_evidence`);
/// there is no other constructor, so joint lanes consume but never
/// manufacture it.
///
/// Single-session consumption contract: the completion binds the
/// minting Session's retained EVENTS identity (`events_id`), not just
/// counts, so a well-formed completion from another session is
/// recognizable as foreign. The DR37 1C/1F joint promotion wiring must,
/// at consumption: (1) consume each completion at most once for its
/// minting Session; (2) refuse when
/// `!completion.binds_events(&session.events_domain())` — a foreign
/// session's completion never promotes here; (3) never persist or replay
/// a completion past its Session's lifetime — the retained FD pins the
/// kernel map ID against reuse only while that history survives, and
/// only within that lifetime is the binding meaningful.
#[allow(dead_code)] // The completion minter consumes the mint; per-field evidence reads stay test-pinned.
#[derive(Debug)]
pub(crate) struct SessionNativeCompletion {
    pub(in crate::attach) terminal_events: u64,
    pub(in crate::attach) terminal_malformed: u64,
    pub(in crate::attach) scrubbed_objects: usize,
    pub(in crate::attach) detach_wall_ms: u64,
    pub(in crate::attach) selected_terminal: bool,
    pub(in crate::attach) events_id: u64,
}

#[allow(dead_code)] // The completion minter consumes the mint; the evidence getters stay test-pinned.
impl SessionNativeCompletion {
    /// The join gates both ends of the mint enforce: the fail-fast at the
    /// top of [`Session::mint_native_completion`] (before the terminal
    /// poll, so a refused mint consumes nothing and no retry can mint
    /// over a split backlog) and the end adjudication here (defense in
    /// depth with the post-poll Q re-check). One shared check, so the two
    /// can never drift.
    pub(in crate::attach) fn join_gates(detach_complete: bool, quiescent: bool) -> Result<()> {
        anyhow::ensure!(
            detach_complete,
            "native completion requires joined producer detach"
        );
        anyhow::ensure!(quiescent, "native completion requires proven quiescence");
        Ok(())
    }

    /// Adjudicate observed native evidence into a completion. Every gate
    /// must hold: joined detach, proven quiescence, no terminal-drain
    /// backlog, no reserved-but-uncommitted EVENTS head. Counts ride along
    /// untouched; an empty scrub (nothing retained) or an ordinary session
    /// (no selection) still mints, since the completed scrub and the
    /// joined detach are the proof, not the counts. `events_id` is the
    /// minting Session's retained EVENTS identity the joint promotion
    /// lane re-checks at consumption (see the struct contract).
    /// (Too many arguments is the honest shape: every gate is injected,
    /// none supplied.)
    #[allow(clippy::too_many_arguments)]
    pub(in crate::attach) fn from_joined_evidence(
        detach_complete: bool,
        quiescent: bool,
        backlog: bool,
        head_pending: bool,
        terminal_events: u64,
        terminal_malformed: u64,
        scrubbed_objects: usize,
        detach_wall_ms: u64,
        selected_terminal: bool,
        events_id: u64,
    ) -> Result<Self> {
        Self::join_gates(detach_complete, quiescent)?;
        Self::refuse_drain_verdict(backlog, head_pending)?;
        Ok(Self {
            terminal_events,
            terminal_malformed,
            scrubbed_objects,
            detach_wall_ms,
            selected_terminal,
            events_id,
        })
    }

    /// EVENTS records the mint's own bounded terminal poll consumed:
    /// post-semantic-drain leftovers and post-Q arrivals, never the
    /// semantic lane's routed batches.
    pub(crate) fn terminal_events(&self) -> u64 {
        self.terminal_events
    }

    /// Malformed records met by the mint's own terminal poll.
    pub(crate) fn terminal_malformed(&self) -> u64 {
        self.terminal_malformed
    }

    /// OBJECT_START rows the mint's scrub zeroed and removed.
    pub(crate) fn scrubbed_objects(&self) -> usize {
        self.scrubbed_objects
    }

    /// Wall time the joined producer detach took, in whole milliseconds.
    pub(crate) fn detach_wall_ms(&self) -> u64 {
        self.detach_wall_ms
    }

    /// True only when a native selection existed and read back TERMINAL
    /// at mint. Ordinary sessions mint with false.
    pub(crate) fn selected_terminal(&self) -> bool {
        self.selected_terminal
    }

    /// The minting Session's retained EVENTS identity.
    pub(crate) fn events_id(&self) -> u64 {
        self.events_id
    }

    /// True only for the retained EVENTS domain this completion was minted
    /// from. The joint promotion lane checks this at consumption: a
    /// completion never promotes a foreign session (see the struct
    /// contract).
    pub(crate) fn binds_events(&self, domain: &events::EventsDomain) -> bool {
        self.events_id == domain.id()
    }

    /// Refuse a terminal poll verdict that already proves the mint
    /// cannot join: backlog past the bound, or a reserved-but-
    /// uncommitted EVENTS head. The pre-scrub fail-fast in
    /// [`Session::mint_native_completion`] and the end adjudication in
    /// `from_joined_evidence` share this one check, so the two can never
    /// drift — and a known-bad verdict refuses before the scrub, whose
    /// error can therefore neither run on doomed evidence nor preempt
    /// the by-name diagnostic.
    pub(in crate::attach) fn refuse_drain_verdict(backlog: bool, head_pending: bool) -> Result<()> {
        anyhow::ensure!(
            !backlog,
            "native completion refused: terminal drain left backlog past its bound"
        );
        anyhow::ensure!(
            !head_pending,
            "native completion refused: EVENTS head reserved but uncommitted"
        );
        Ok(())
    }
}

/// Sticky refusal for the native completion mint: once an attempt fails
/// after its terminal poll consumed records, the Session can never mint
/// again — a retry would drain only the leftover tail and mint over the
/// consumed prefix the refusal ate (65,537 queued: attempt 1 eats 65,536
/// and refuses for backlog; attempt 2 would mint terminal_events=1 over
/// the forgotten attempt 1). Pre-consumption refusals — the admission
/// and join gates, the selected gate, consumer setup — ate nothing and
/// leave the mint admissible.
#[derive(Default)]
pub(in crate::attach) struct NativeCompletionMint {
    pub(in crate::attach) failed_after_consumption: bool,
}

impl NativeCompletionMint {
    /// Fail-fast admission at the top of the mint, before the terminal
    /// poll: a Session poisoned by a destructive mint failure refuses
    /// without consuming anything further.
    pub(in crate::attach) fn admit(&self) -> Result<()> {
        anyhow::ensure!(
            !self.failed_after_consumption,
            "native completion refused: a prior mint attempt failed after consuming terminal evidence"
        );
        Ok(())
    }

    /// Record a failure after the terminal poll consumed: the mint is
    /// terminally refused for this Session.
    pub(in crate::attach) fn record_destructive_failure(&mut self) {
        self.failed_after_consumption = true;
    }
}

/// Bound on the completion minter's preserved first mint failure:
/// generous over one-line mint refusals, and the gap path reports
/// each preserved failure exactly once.
pub(crate) const COMPLETION_FIRST_FAILURE_MAX: usize = 512;

/// The production native completion minter (DR37 D4/A→B): owns
/// wound-down Sessions and mints one lifecycle completion per
/// genuinely disposed domain. Each poll attempts the held Session's
/// own terminal proof (joined detach, proven quiescence,
/// backlog-free terminal drain, object-start scrub); unmet gates
/// poll `None` and the namespace holds, never forced. A minted
/// Session is spent (its terminal evidence consumed) and drops with
/// its maps; a domain/Session pairing that disagrees drops closed
/// instead of retiring the wrong namespace. A failed mint polls
/// `None` too, but its cause is preserved (first failure, bounded)
/// for the driver's diagnostic take instead of vanishing.
#[derive(Default)]
pub(crate) struct NativeCompletionMinter {
    pub(in crate::attach) pending: std::collections::HashMap<capture::NativeDomainId, Session>,
    pub(in crate::attach) first_failure: Option<String>,
}

impl NativeCompletionMinter {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Preserve a mint failure for the diagnostic take: first one
    /// wins, truncated to [`COMPLETION_FIRST_FAILURE_MAX`] on a
    /// character boundary. Later failures never displace it, so the
    /// reported cause is always the original refusal.
    pub(in crate::attach) fn record_first_failure(&mut self, mut failure: String) {
        if self.first_failure.is_some() {
            return;
        }
        if failure.len() > COMPLETION_FIRST_FAILURE_MAX {
            let mut end = COMPLETION_FIRST_FAILURE_MAX;
            while !failure.is_char_boundary(end) {
                end -= 1;
            }
            failure.truncate(end);
        }
        self.first_failure = Some(failure);
    }

    /// Whether the Session held for `filed` is that domain's by its own
    /// account. One that is not is dropped, so the wrong namespace never
    /// retires, and the cause is kept: the namespace now stays unproven.
    pub(in crate::attach) fn check_pairing(
        &mut self,
        filed: capture::NativeDomainId,
        own: Option<capture::NativeDomainId>,
    ) -> bool {
        if own == Some(filed) {
            return true;
        }
        self.pending.remove(&filed);
        self.record_first_failure("the wound-down session belongs to another domain".to_string());
        false
    }
}

impl crate::inventory_promotion::lifecycle::NativeCompletionSource for NativeCompletionMinter {
    fn poll_completion(
        &mut self,
        domain: capture::NativeDomainId,
    ) -> Option<crate::inventory_promotion::lifecycle::SessionNativeCompletion> {
        let own = self.pending.get(&domain)?.native_domain();
        if !self.check_pairing(domain, own) {
            return None;
        }
        let session = self.pending.get_mut(&domain)?;
        if let Err(error) = session.mint_native_completion() {
            self.record_first_failure(format!("{error:#}"));
            return None;
        }
        self.pending.remove(&domain);
        Some(crate::inventory_promotion::lifecycle::SessionNativeCompletion::completed(domain))
    }

    fn note_wound_down(&mut self, domain: capture::NativeDomainId, session: Session) {
        self.pending.insert(domain, session);
    }

    fn take_first_failure(&mut self) -> Option<String> {
        self.first_failure.take()
    }
}
