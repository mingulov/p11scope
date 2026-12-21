//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/mod.rs
//! Scripted lane startups: queued subset preparations plus one
//! live-start verdict, consumed in order by the startup above, so
//! the seal twins drive the real match arms without manifests or
//! BPF. The `with` guard clears leftovers, so a twin that returns
//! early cannot leak scripts into the next test on its thread.
use super::*;
use std::collections::VecDeque;
type Preparation = crate::discovery::engine::inventory_coordinator::semantics::SubsetPreparation;
type StartVerdict = Result<
    crate::inventory_semantics::AttestedSemanticLane,
    crate::inventory_semantics::SemanticRefusal,
>;
/// A boundary stimulus: runs once when its scripted event is
/// consumed, before the production caller sees the value.
type StartupHook = Box<dyn FnOnce()>;
/// One scripted live-start request: the attach scope plus the
/// requested journal mode (`None` = ordinary start, `Some(sizes)`
/// = journal start with the sizes flag as given). Twins drain
/// these through `take_starts` to prove the retry runs the base
/// journal (scope alone cannot tell a sizes retry from a base one).
#[derive(Debug, Clone)]
pub(super) struct StartRecord {
    pub(super) scope: Scope,
    pub(super) key_sizes: Option<bool>,
}
thread_local! {
    static PREPARE: std::cell::RefCell<VecDeque<Preparation>> =
        const { std::cell::RefCell::new(VecDeque::new()) };
    static START: std::cell::RefCell<VecDeque<StartVerdict>> =
        const { std::cell::RefCell::new(VecDeque::new()) };
    static STARTS: std::cell::RefCell<Vec<StartRecord>> =
        const { std::cell::RefCell::new(Vec::new()) };
    // The journal request per scripted start (`None` ordinary,
    // `Some(key_sizes)` journal), in order: the sizes-off retry
    // twin proves the second start re-seals the journal without
    // sizes instead of falling through to ordinary.
    static START_JOURNALS: std::cell::RefCell<Vec<Option<bool>>> =
        const { std::cell::RefCell::new(Vec::new()) };
    // Late-stop probes (F1): one hook per consumed scripted
    // boundary event, in order. A peek hook latches the run
    // control while `take_peek` returns; a start hook latches
    // while `take_start_verdict` returns. Tests queue them
    // after priming earlier events, so each fires exactly at
    // the scripted stimulus. Empty in every other test.
    static PEEK_HOOKS: std::cell::RefCell<VecDeque<StartupHook>> =
        const { std::cell::RefCell::new(VecDeque::new()) };
    static START_HOOKS: std::cell::RefCell<VecDeque<StartupHook>> =
        const { std::cell::RefCell::new(VecDeque::new()) };
    // One hook per consumed scripted preparation, in order: the
    // stop-blind retry twins (D2) latch the operator counter while
    // a mint returns, so the post-mint checks are exercised.
    static PREPARE_HOOKS: std::cell::RefCell<VecDeque<StartupHook>> =
        const { std::cell::RefCell::new(VecDeque::new()) };
}
type AdmissionRecord =
    Option<std::collections::BTreeSet<crate::discovery::identity::PinnedContentKey>>;
thread_local! {
    static PREPARE_ADMISSIONS: std::cell::RefCell<Vec<AdmissionRecord>> =
        const { std::cell::RefCell::new(Vec::new()) };
}
/// Record the coordinator's scan-mint admission each scan-subset
/// mint reads, in order: the driver's settle-to-mint handoff.
pub(super) fn record_prepare_admission(admission: AdmissionRecord) {
    PREPARE_ADMISSIONS.with(|recorded| recorded.borrow_mut().push(admission));
}
type MintHook = Box<dyn FnOnce(&mut InventoryCoordinator<OsProcessSource>)>;
thread_local! {
    static MINT_HOOKS: std::cell::RefCell<VecDeque<MintHook>> =
        const { std::cell::RefCell::new(VecDeque::new()) };
}
/// Queue one stimulus for the next scan start mint: it runs on the
/// coordinator just before that mint reads its sources.
pub(super) fn queue_mint_hook(hook: MintHook) {
    MINT_HOOKS.with(|queued| queued.borrow_mut().push_back(hook));
}
pub(super) fn run_mint_hook(coordinator: &mut InventoryCoordinator<OsProcessSource>) {
    if let Some(hook) = MINT_HOOKS.with(|queued| queued.borrow_mut().pop_front()) {
        hook(coordinator);
    }
}
thread_local! {
    static START_PINS: std::cell::RefCell<Vec<crate::discovery::identity::PinnedObjects>> =
        const { std::cell::RefCell::new(Vec::new()) };
}
/// Record the pins of each scripted start's attach subset.
pub(super) fn record_start_pins(pins: crate::discovery::identity::PinnedObjects) {
    START_PINS.with(|recorded| recorded.borrow_mut().push(pins));
}
/// Drain the recorded start pins, in order.
pub(super) fn take_start_pins() -> Vec<crate::discovery::identity::PinnedObjects> {
    START_PINS.with(|recorded| recorded.take())
}
/// Drain the recorded scan-mint admissions, in order.
pub(super) fn take_prepare_admissions() -> Vec<AdmissionRecord> {
    PREPARE_ADMISSIONS.with(|recorded| recorded.take())
}
pub(super) fn take_prepared() -> Option<Preparation> {
    let prepared = PREPARE.with(|queued| queued.borrow_mut().pop_front());
    if prepared.is_some()
        && let Some(hook) = PREPARE_HOOKS.with(|queued| queued.borrow_mut().pop_front())
    {
        hook();
    }
    prepared
}
/// Scripted preparations not yet consumed: a twin proves no mint
/// ran past a stop by the count left.
pub(super) fn prepared_left() -> usize {
    PREPARE.with(|queued| queued.borrow().len())
}
/// Queue one preparation stimulus: it runs when the next scripted
/// preparation is consumed.
pub(super) fn queue_prepare_hook(hook: StartupHook) {
    PREPARE_HOOKS.with(|queued| queued.borrow_mut().push_back(hook));
}
pub(super) fn take_start_verdict() -> Option<StartVerdict> {
    let verdict = START.with(|queued| queued.borrow_mut().pop_front());
    if verdict.is_some() {
        run_start_hook();
    }
    verdict
}
/// Record one scripted start's attach scope and requested
/// journal mode, in order. Twins drain the records through
/// `take_starts` to prove the lane started over the run's scope
/// (a cgroup seal must carry the cgroup's BPF membership gate,
/// never a widened system scope) in the requested journal mode.
pub(super) fn record_start(scope: &Scope, key_sizes: Option<bool>) {
    STARTS.with(|recorded| {
        recorded.borrow_mut().push(StartRecord {
            scope: scope.clone(),
            key_sizes,
        })
    });
}
pub(super) fn take_starts() -> Vec<StartRecord> {
    STARTS.with(|recorded| recorded.take())
}
pub(super) fn take_start_scopes() -> Vec<Scope> {
    take_starts().into_iter().map(|start| start.scope).collect()
}
/// Record one scripted start's journal request, in order.
pub(super) fn record_start_journal(journal: Option<bool>) {
    START_JOURNALS.with(|recorded| recorded.borrow_mut().push(journal));
}
/// Drain the recorded journal requests, in order.
pub(super) fn take_start_journals() -> Vec<Option<bool>> {
    START_JOURNALS.with(|recorded| recorded.take())
}
pub(super) fn with<R>(
    prepares: Vec<Preparation>,
    start: Option<StartVerdict>,
    run: impl FnOnce() -> R,
) -> R {
    with_start_queue(prepares, start.into_iter().collect(), run)
}
/// Queue several live-start verdicts, consumed in order: the
/// fallback twin scripts the journal refusal and the ordinary
/// retry behind it. Like `with`, leftovers are cleared.
pub(super) fn with_start_queue<R>(
    prepares: Vec<Preparation>,
    starts: Vec<StartVerdict>,
    run: impl FnOnce() -> R,
) -> R {
    struct Restore;
    impl Drop for Restore {
        fn drop(&mut self) {
            PREPARE.with(|queued| queued.borrow_mut().clear());
            START.with(|queued| queued.borrow_mut().clear());
            STARTS.with(|recorded| recorded.borrow_mut().clear());
            START_JOURNALS.with(|recorded| recorded.borrow_mut().clear());
            PREPARE_ADMISSIONS.with(|recorded| recorded.borrow_mut().clear());
            START_PINS.with(|recorded| recorded.borrow_mut().clear());
            MINT_HOOKS.with(|queued| queued.borrow_mut().clear());
            START_HOOKS.with(|queued| queued.borrow_mut().clear());
            PREPARE_HOOKS.with(|queued| queued.borrow_mut().clear());
        }
    }
    PREPARE.with(|queued| queued.borrow_mut().extend(prepares));
    START.with(|queued| queued.borrow_mut().extend(starts));
    let _restore = Restore;
    run()
}
/// One scripted settle peek per deferred-seal attempt:
/// `Some(set)` = the mint sees `set` complete, `None` = the mint
/// fails. Separate from the start queue: twins that never peek
/// leave it empty and drive the production mint unchanged.
type PeekScript = Option<std::collections::BTreeSet<crate::discovery::identity::PinnedObjectId>>;
thread_local! {
    static PEEK: std::cell::RefCell<VecDeque<PeekScript>> =
        const { std::cell::RefCell::new(VecDeque::new()) };
}
pub(super) fn take_peek() -> Option<PeekScript> {
    let peek = PEEK.with(|queued| queued.borrow_mut().pop_front());
    if peek.is_some() {
        run_peek_hook();
    }
    peek
}
/// Queue settle peeks plus one start script, consumed in order;
/// like `with`, leftovers are cleared.
pub(super) fn with_peek<R>(
    peeks: Vec<PeekScript>,
    prepares: Vec<Preparation>,
    start: Option<StartVerdict>,
    run: impl FnOnce() -> R,
) -> R {
    with_peek_queue(peeks, prepares, start.into_iter().collect(), run)
}
/// Queue settle peeks plus several live-start verdicts, consumed
/// in order: the failed-peek twin scripts the fall-through's
/// journal refusal and ordinary retry behind the final seat. Like
/// `with`, leftovers are cleared.
pub(super) fn with_peek_queue<R>(
    peeks: Vec<PeekScript>,
    prepares: Vec<Preparation>,
    starts: Vec<StartVerdict>,
    run: impl FnOnce() -> R,
) -> R {
    struct RestorePeek;
    impl Drop for RestorePeek {
        fn drop(&mut self) {
            PEEK.with(|queued| queued.borrow_mut().clear());
            PEEK_HOOKS.with(|queued| queued.borrow_mut().clear());
        }
    }
    PEEK.with(|queued| queued.borrow_mut().extend(peeks));
    let _restore = RestorePeek;
    with_start_queue(prepares, starts, run)
}
/// Queue one peek stimulus: it runs when the next scripted
/// peek is consumed. Queued after priming so it fires exactly
/// at the intended settle event.
pub(super) fn queue_peek_hook(hook: StartupHook) {
    PEEK_HOOKS.with(|queued| queued.borrow_mut().push_back(hook));
}
/// Queue one live-start stimulus: it runs when the next
/// scripted start verdict is consumed.
pub(super) fn queue_start_hook(hook: StartupHook) {
    START_HOOKS.with(|queued| queued.borrow_mut().push_back(hook));
}
fn run_peek_hook() {
    if let Some(hook) = PEEK_HOOKS.with(|queued| queued.borrow_mut().pop_front()) {
        hook();
    }
}
fn run_start_hook() {
    if let Some(hook) = START_HOOKS.with(|queued| queued.borrow_mut().pop_front()) {
        hook();
    }
}
