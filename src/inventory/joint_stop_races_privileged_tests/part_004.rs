
/// (c) An abandon with resolved calls still in the lane stash is counted
/// in the stop or named in a gap, never silent; and no abandon gap
/// appears without an abandonment.
fn check_stop_abandon(outcome: &StopOutcome, offset_ms: u64) -> Result<()> {
    let abandoned = outcome.finish.contains("abandoned") || outcome.begin.contains("abandoned");
    if abandoned && outcome.stash_floor.is_some() {
        ensure!(
            outcome.api_a == outcome.a_semantic || outcome.abandon_gap.is_some(),
            "offset {offset_ms}: abandon with a stashed resolve is counted or gapped: {outcome}"
        );
    } else {
        ensure!(
            outcome.abandon_gap.is_none(),
            "offset {offset_ms}: abandon gap without abandonment: {outcome}"
        );
        eprintln!(
            "JOINT_STOP offset={offset_ms}: no abandon-with-stash \
                 (finish={} stash={:?})",
            outcome.finish, outcome.stash_floor,
        );
    }
    Ok(())
}

/// Primary: the finish reaches Published, then WoundDown.
fn check_stop_terminal(outcome: &StopOutcome, offset_ms: u64) -> Result<()> {
    ensure!(
        stop_reached_wound_down(outcome),
        "offset {offset_ms}: the finish must reach Published then WoundDown: {outcome}"
    );
    Ok(())
}

fn stop_reached_wound_down(outcome: &StopOutcome) -> bool {
    outcome.finish == "published" && outcome.wound == "joined" && outcome.taken
}

/// (d) The two-owner reconciliation holds on every passing case: every
/// entered call on both edges is attributed, refused or disclosed-shed,
/// never silently lost. After the terminal check so a wedged finish
/// keeps its wedge diagnostic.
fn check_stop_reconcile(outcome: &StopOutcome, offset_ms: u64) -> Result<()> {
    ensure!(
        outcome.reconciled,
        "offset {offset_ms}: two-owner reconciliation failed: {}",
        outcome.reconcile_detail,
    );
    Ok(())
}

/// The cell's single verdict record, built only from the test's own
/// case ledger (never from log text): the selection, every opened case
/// with its collected outcome and completion, and one typed terminal.
#[derive(serde::Serialize)]
struct StopVerdictRecord {
    schema: &'static str,
    cell: &'static str,
    /// `None` when the selectors themselves were refused.
    selection: Option<StopSelection>,
    cases: Vec<StopCaseRecord>,
    terminal: StopTerminal,
}

#[derive(Clone, PartialEq, Eq, serde::Serialize)]
struct StopSelection {
    preps: Vec<usize>,
    offsets: Vec<usize>,
}

/// One opened case. `branch` is set once at the linkage decision
/// (`linked`, or the no-feed tag), `outcome` once after a linked drive,
/// and `completed` only by `judge` after every stop check passed.
#[derive(serde::Serialize)]
struct StopCaseRecord {
    name: String,
    index: usize,
    prep: usize,
    offset_ms: u64,
    branch: Option<&'static str>,
    /// Quanta serviced after q1 before the linkage decision (set with
    /// `branch`); a linked no-feed verdict other than fell-back spends
    /// all `STOP_JOIN_QUANTA` (the validator refuses one that did not).
    join_quanta: Option<u64>,
    /// Discovery passes the join ran (`stop_join_passes_for` its quanta).
    join_passes: Option<u64>,
    /// Joint feeds installed when the join ended (set with `branch`).
    join_feeds: Option<u64>,
    outcome: Option<StopOutcome>,
    /// Set exactly on a no-feed case: the evidence behind its branch.
    no_feed: Option<NoFeedProbe>,
    completed: bool,
    #[serde(skip)]
    failed_check: Option<StopCheck>,
}

/// How the cell ended. The variants are built only by
/// `StopLedger::finish`, which asserts the combinations that cannot
/// describe a real run: a preclusion is the first case's S1 tag with
/// nothing linked or collected; a wedge is a linked, collected case
/// whose first failing check is the terminal one (never a success).
#[derive(Debug, PartialEq, Eq, serde::Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
enum StopTerminal {
    /// Every case of the full selection completed.
    Qualified,
    /// Every selected case completed, but the selection was narrowed.
    Narrowed,
    /// Case 0 sealed S1 before anything was linked: environmental.
    Precluded {
        case: usize,
        cause: &'static str,
        receipt: &'static str,
    },
    /// Any other no-feed case (a linked session's typed cause or
    /// unattributed, or S1 after a linked case).
    NoFeed {
        case: usize,
        cause: &'static str,
        receipt: &'static str,
    },
    /// The last case failed exactly at the Published-then-WoundDown check.
    Wedge { case: usize },
    /// Any other failure; `case` is `None` before the first case opened.
    CaseFailed {
        case: Option<usize>,
        stage: &'static str,
        check: Option<StopCheck>,
        error: String,
    },
}

#[derive(Default)]
struct StopLedger {
    selection: Option<StopSelection>,
    cases: Vec<StopCaseRecord>,
}

impl StopLedger {
    fn select(&mut self, preps: Vec<usize>, offsets: Vec<usize>) {
        assert!(self.selection.is_none(), "the matrix selects once");
        self.selection = Some(StopSelection { preps, offsets });
    }

    /// Open case `index`; only after the previous case completed, in
    /// matrix order.
    fn open(&mut self, index: usize) -> &mut StopCaseRecord {
        assert!(index < STOP_CASES, "case {index} is outside the matrix");
        assert!(
            self.cases
                .last()
                .is_none_or(|last| last.completed && last.index < index),
            "case {index} opens only after the previous case completed"
        );
        self.cases.push(StopCaseRecord {
            name: format!("wp7-stop{index}"),
            index,
            prep: index / STOP_OFFSETS_MS.len(),
            offset_ms: STOP_OFFSETS_MS[index % STOP_OFFSETS_MS.len()],
            branch: None,
            join_quanta: None,
            join_passes: None,
            join_feeds: None,
            outcome: None,
            no_feed: None,
            completed: false,
            failed_check: None,
        });
        self.cases.last_mut().expect("just pushed")
    }

    fn full_selection(&self) -> bool {
        self.selection.as_ref().is_some_and(|selection| {
            selection.preps == (0..STOP_PREPS.len()).collect::<Vec<_>>()
                && selection.offsets == (0..STOP_OFFSETS_MS.len()).collect::<Vec<_>>()
        })
    }

    fn finish(self, result: &Result<()>) -> StopVerdictRecord {
        let terminal = match result {
            Ok(()) => {
                assert!(
                    self.cases.iter().all(|case| case.completed),
                    "a passing matrix completed every opened case"
                );
                if self.full_selection() && self.cases.len() == STOP_CASES {
                    StopTerminal::Qualified
                } else {
                    StopTerminal::Narrowed
                }
            }
            Err(error) => self.failure_terminal(error),
        };
        StopVerdictRecord {
            schema: STOP_VERDICT_SCHEMA,
            cell: STOP_CELL,
            selection: self.selection,
            cases: self.cases,
            terminal,
        }
    }

    fn failure_terminal(&self, error: &anyhow::Error) -> StopTerminal {
        let error = format!("{error:#}");
        let Some(last) = self.cases.last() else {
            return StopTerminal::CaseFailed {
                case: None,
                stage: "setup",
                check: None,
                error,
            };
        };
        assert!(!last.completed, "a failing matrix fails in its open case");
        match (last.branch, &last.outcome, last.failed_check) {
            (None, _, _) => {
                assert!(last.outcome.is_none(), "no outcome before linkage");
                StopTerminal::CaseFailed {
                    case: Some(last.index),
                    stage: "setup",
                    check: None,
                    error,
                }
            }
            (Some("linked"), None, _) => StopTerminal::CaseFailed {
                case: Some(last.index),
                stage: "drive",
                check: None,
                error,
            },
            (Some("linked"), Some(outcome), Some(StopCheck::Terminal)) => {
                assert!(
                    !stop_reached_wound_down(outcome),
                    "a wedge never describes a finish that reached WoundDown"
                );
                StopTerminal::Wedge { case: last.index }
            }
            (Some("linked"), Some(_), check) => {
                assert!(check.is_some(), "a collected case fails only in a check");
                StopTerminal::CaseFailed {
                    case: Some(last.index),
                    stage: "check",
                    check,
                    error,
                }
            }
            (Some(tag), outcome, check) => {
                assert!(
                    outcome.is_none() && check.is_none(),
                    "a no-feed case is never driven"
                );
                assert!(
                    last.no_feed.is_some(),
                    "a no-feed case carries the evidence it sampled"
                );
                let receipt = no_feed_receipt(tag);
                let first_and_full =
                    self.cases.len() == 1 && last.index == 0 && self.full_selection();
                if tag == "s1-precluded" && first_and_full {
                    StopTerminal::Precluded {
                        case: last.index,
                        cause: tag,
                        receipt,
                    }
                } else {
                    StopTerminal::NoFeed {
                        case: last.index,
                        cause: tag,
                        receipt,
                    }
                }
            }
        }
    }
}

impl StopCaseRecord {
    /// Record the linkage decision, once, before anything is driven.
    /// Record the linkage decision and the join behind it. The join
    /// loop alone fixes its quanta and passes, so their bound and
    /// schedule are asserted; the feeds come from the product, so how
    /// they relate to the branch is recorded, never asserted (the
    /// validator's `join-bound` check refuses an inconsistent record
    /// and the record still prints).
    fn link(&mut self, branch: &JointBranch, join: StopJoin) {
        assert!(self.branch.is_none(), "{}: linked once", self.name);
        assert!(
            join.quanta <= STOP_JOIN_QUANTA,
            "{}: the join spends at most {STOP_JOIN_QUANTA} quanta",
            self.name
        );
        assert_eq!(
            join.passes,
            stop_join_passes_for(join.quanta),
            "{}: the join runs its scheduled discovery passes",
            self.name
        );
        self.branch = Some(no_feed_branch_tag(branch).unwrap_or("linked"));
        self.join_quanta = Some(join.quanta);
        self.join_passes = Some(join.passes);
        self.join_feeds = Some(join.feeds);
    }

    /// Record what a no-feed case sampled, once, after its linkage.
    fn note_no_feed(&mut self, probe: NoFeedProbe) {
        assert!(
            self.branch.is_some_and(|branch| branch != "linked"),
            "{}: only a no-feed case carries a no-feed probe",
            self.name
        );
        assert!(self.no_feed.is_none(), "{}: one probe per case", self.name);
        self.no_feed = Some(probe);
    }

    /// Record the collected outcome of a linked drive, once.
    fn collect(&mut self, outcome: StopOutcome) {
        assert_eq!(
            self.branch,
            Some("linked"),
            "{}: only a linked case collects an outcome",
            self.name
        );
        assert!(
            self.outcome.is_none(),
            "{}: one outcome per case",
            self.name
        );
        assert_eq!(
            outcome.offset_ms, self.offset_ms,
            "{}: the outcome belongs to the case's offset",
            self.name
        );
        self.outcome = Some(outcome);
    }

    /// Run the full assert set; the case completes only when every
    /// check passes.
    fn judge(&mut self) -> Result<()> {
        let outcome = self
            .outcome
            .as_ref()
            .expect("a case is judged after its outcome is collected");
        match stop_check_failure(outcome, self.offset_ms) {
            None => {
                self.completed = true;
                Ok(())
            }
            Some((check, error)) => {
                self.failed_check = Some(check);
                Err(error)
            }
        }
    }
}

/// The receipt text of a no-feed tag (the cause the case's error names).
fn no_feed_receipt(tag: &str) -> &'static str {
    let branch = match tag {
        "s1-precluded" => JointBranch::S1,
        "no-feeds-fell-back" => JointBranch::FellBack,
        "no-feeds-receipt-starved" => JointBranch::ReceiptStarved,
        "no-feeds-calls-shed" => JointBranch::CallsShed,
        "no-feeds-unattributed" => JointBranch::Unattributed,
        other => panic!("not a no-feed tag: {other}"),
    };
    no_feed_reason(&branch).expect("a no-feed branch names its cause")
}

/// The single record line: the marker, then the compact JSON (which
/// escapes every control character, so the record is one line).
fn stop_verdict_line(record: &StopVerdictRecord) -> String {
    let json = serde_json::to_string(record).expect("the verdict record serializes");
    format!("{STOP_VERDICT_MARKER}{json}")
}

/// The stop cell must evaluate on the linked journal session: pin the
/// journal request in `start_joint_lane`, so a revert to `None` (which
/// would seal S1 and preclude every case) fails here instead of
/// passing dry anywhere. The pin reads the helper above its own body
/// (never its own literals) and checks the actual `start_live` call's
/// journal argument, so a comment mentioning the marker cannot
/// satisfy it.
#[test]
fn joint_lane_requests_the_linked_journal_session() {
    let source = crate::test_support::split_sources::read(
        "src/inventory/joint_stop_races_privileged_tests.rs",
    );
    let head = source
        .split_once("fn joint_lane_requests_the_linked_journal_session(")
        .expect("the pin keeps its name")
        .0;
    assert_eq!(
        head.matches("fn start_joint_lane(").count(),
        1,
        "the joint lane starter is defined once above the pin"
    );
    let body = head
        .split_once("fn start_joint_lane(")
        .expect("the joint lane starter keeps its name")
        .1
        .split_once("\n}\n")
        .expect("top-level fns close at column 0")
        .0;
    assert!(
        body.contains("JournalSpec { key_sizes: false }"),
        "the lane builds a journal spec: {body}"
    );
    let call = body
        .split_once("start_live(")
        .expect("the lane starts its session")
        .1;
    let mut depth = 1u32;
    let mut end = None;
    for (at, byte) in call.bytes().enumerate() {
        match byte {
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    end = Some(at);
                    break;
                }
            }
            _ => {}
        }
    }
    let args = &call[..end.expect("the start_live call closes")];
    let last = args
        .split(',')
        .map(str::trim)
        .rfind(|part| !part.is_empty())
        .expect("the call takes arguments");
    assert_eq!(
        last, "Some(&journal)",
        "the lane requests the linked session: {body}"
    );
}

/// Healthy stop outcome for the oracle twins: Published then WoundDown,
/// A's calls published, the two-owner equation reconciled.
fn healthy_stop_outcome() -> StopOutcome {
    StopOutcome {
        offset_ms: 5,
        begin: "polling".to_string(),
        finish_polls: 3,
        finish: "published".to_string(),
        first_error: None,
        latched: false,
        latch_code: None,
        h0_stop: "committed".to_string(),
        wound: "joined".to_string(),
        wound_polls: 1,
        taken: true,
        minted: true,
        stash_floor: None,
        stop_counts: (2, 0, 0, 0),
        api_a: 2,
        a_semantic: 2,
        lane_shed: 0,
        reconciled: true,
        reconcile_detail: "reconciled".to_string(),
        abandon_gap: None,
        branch: "linked".to_string(),
    }
}

#[test]
fn stop_outcome_accepts_the_healthy_published_case() {
    let outcome = healthy_stop_outcome();
    check_stop_outcome(&outcome, outcome.offset_ms)
        .expect("the healthy Published/WoundDown case passes");
}

#[test]
fn stop_outcome_refuses_a_b_side_silent_loss() {
    let mut outcome = healthy_stop_outcome();
    // B loses one call with no matching named gap: the equation names
    // the shortfall, while A and the stop state stay healthy.
    outcome.reconciled = false;
    outcome.reconcile_detail =
        "wp7-stop0-stop: every entered call is attributed or refused on its own \
         caller with no shed: caller deficits sum 1"
            .to_string();
    let error = check_stop_outcome(&outcome, outcome.offset_ms)
        .expect_err("a B-side silent loss must fail the case");
    let text = format!("{error:?}");
    assert!(
        text.contains("reconciliation"),
        "the failure names reconciliation: {text}"
    );
    assert!(
        text.contains("caller deficits sum 1"),
        "the failure carries the equation diagnostic: {text}"
    );
}

#[test]
fn stop_outcome_accepts_a_counted_and_disclosed_shed() {
    let mut outcome = healthy_stop_outcome();
    // One call shed in the named caller-less gap: the equation holds
    // and the shed is disclosed, so the case still passes.
    outcome.api_a = 1;
    outcome.lane_shed = 1;
    outcome.reconciled = true;
    outcome.reconcile_detail = "reconciled".to_string();
    check_stop_outcome(&outcome, outcome.offset_ms).expect("a counted and disclosed shed passes");
}

fn healthy_stop_outcome_at(offset_ms: u64) -> StopOutcome {
    let mut outcome = healthy_stop_outcome();
    outcome.offset_ms = offset_ms;
    outcome
}

fn full_stop_ledger() -> StopLedger {
    let mut ledger = StopLedger::default();
    ledger.select(
        (0..STOP_PREPS.len()).collect(),
        (0..STOP_OFFSETS_MS.len()).collect(),
    );
    ledger
}

/// The join of a linked case whose feeds installed during q1.
const LINKED_JOIN: StopJoin = StopJoin {
    quanta: 0,
    passes: 0,
    feeds: 1,
};

/// The join a fell-back case ended: feeds installed after three quanta.
const FELL_BACK_JOIN: StopJoin = StopJoin {
    quanta: 3,
    passes: 1,
    feeds: 2,
};

/// The join a linked no-feed case spends: the whole bound, no feed.
const SPENT_JOIN: StopJoin = StopJoin {
    quanta: STOP_JOIN_QUANTA,
    passes: 4,
    feeds: 0,
};

/// Open `index`, link it, collect `outcome` and judge it.
fn judge_stop_case(ledger: &mut StopLedger, index: usize, outcome: StopOutcome) -> Result<()> {
    let case = ledger.open(index);
    case.link(&JointBranch::Linked, LINKED_JOIN);
    case.collect(outcome);
    case.judge()
}

fn completed_stop_cases(ledger: &mut StopLedger, count: usize) {
    for index in 0..count {
        let offset = STOP_OFFSETS_MS[index % STOP_OFFSETS_MS.len()];
        judge_stop_case(ledger, index, healthy_stop_outcome_at(offset))
            .expect("a healthy case completes");
    }
}

/// Link `case` to a no-feed branch with a sampled probe, as the drive does.
fn link_no_feed(case: &mut StopCaseRecord, branch: JointBranch) {
    let linked = !matches!(branch, JointBranch::S1);
    let fell_back = matches!(branch, JointBranch::FellBack);
    let starved = matches!(branch, JointBranch::ReceiptStarved);
    let shed = matches!(branch, JointBranch::CallsShed);
    let join = match branch {
        JointBranch::S1 => StopJoin::default(),
        JointBranch::FellBack => FELL_BACK_JOIN,
        _ => SPENT_JOIN,
    };
    case.link(&branch, join);
    case.note_no_feed(NoFeedProbe {
        joint_feeds: 0,
        journal_linked: linked,
        backstop_routed: 0,
        birth_capacity: None,
        drive: "live=1".to_string(),
        gaps: vec![NoFeedGap {
            subject: "s".to_string(),
            reason: "r".to_string(),
            count: 1,
        }],
        no_receipt: u64::from(starved),
        partition: u64::from(starved),
        shed: 17 * u64::from(shed),
        foreign_shed: 0,
        fallback: 2 * u64::from(fell_back),
    });
}

fn stop_terminal_of(ledger: StopLedger, result: Result<()>) -> StopTerminal {
    ledger.finish(&result).terminal
}

#[test]
fn stop_case_completes_only_after_every_check_passes() {
    let mut ledger = full_stop_ledger();
    judge_stop_case(&mut ledger, 0, healthy_stop_outcome_at(0)).expect("healthy");
    assert!(ledger.cases[0].completed, "a passing case completes");
    let mut failed = healthy_stop_outcome_at(1);
    failed.reconciled = false;
    failed.reconcile_detail = "caller deficits sum 1".to_string();
    let error = judge_stop_case(&mut ledger, 1, failed).expect_err("a failed check");
    assert!(
        format!("{error:?}").contains("reconciliation"),
        "the case error carries the check error: {error:?}"
    );
    assert!(!ledger.cases[1].completed, "a failed case never completes");
    assert_eq!(ledger.cases[1].failed_check, Some(StopCheck::Reconcile));
}

#[test]
fn stop_check_failure_names_the_first_failing_check() {
    let offset = 5;
    assert!(stop_check_failure(&healthy_stop_outcome_at(offset), offset).is_none());
    let mut at_q = healthy_stop_outcome_at(offset);
    at_q.api_a = 1;
    at_q.finish = "unpublished".to_string();
    assert_eq!(
        stop_check_failure(&at_q, offset).map(|failure| failure.0),
        Some(StopCheck::AtQ),
        "an at-Q failure precedes the terminal check"
    );
    let mut latch = healthy_stop_outcome_at(offset);
    latch.first_error = Some("boom".to_string());
    assert_eq!(
        stop_check_failure(&latch, offset).map(|failure| failure.0),
        Some(StopCheck::Latch)
    );
    let mut abandon = healthy_stop_outcome_at(offset);
    abandon.abandon_gap = Some("for lane stop: x".to_string());
    assert_eq!(
        stop_check_failure(&abandon, offset).map(|failure| failure.0),
        Some(StopCheck::Abandon)
    );
    let mut wedge = healthy_stop_outcome_at(offset);
    wedge.wound = "unwound".to_string();
    assert_eq!(
        stop_check_failure(&wedge, offset).map(|failure| failure.0),
        Some(StopCheck::Terminal)
    );
    let mut reconcile = healthy_stop_outcome_at(offset);
    reconcile.reconciled = false;
    assert_eq!(
        stop_check_failure(&reconcile, offset).map(|failure| failure.0),
        Some(StopCheck::Reconcile)
    );
}

/// One shared record pins both sides: the Rust ledger serializes a
/// healthy full matrix to exactly the fixture the Python validator
/// table builds its rows from.
#[test]
fn stop_verdict_record_matches_the_shared_qualified_fixture() {
    let mut ledger = full_stop_ledger();
    completed_stop_cases(&mut ledger, STOP_CASES);
    let record = ledger.finish(&Ok(()));
    assert_eq!(record.terminal, StopTerminal::Qualified);
    let line = stop_verdict_line(&record);
    assert!(!line.contains('\n'), "the record is one line");
    let json = line
        .strip_prefix(STOP_VERDICT_MARKER)
        .expect("the line opens with the marker");
    let produced: serde_json::Value = serde_json::from_str(json).expect("the record is JSON");
    let fixture: serde_json::Value = serde_json::from_str(include_str!(
        "../../../tests/fixtures/joint-stop-verdict-qualified.json"
    ))
    .expect("the fixture is JSON");
    assert_eq!(
        produced, fixture,
        "the record drifts from the shared fixture"
    );
}

#[test]
fn stop_verdict_qualifies_only_the_full_selection() {
    let mut ledger = StopLedger::default();
    ledger.select(vec![0], (0..STOP_OFFSETS_MS.len()).collect());
    completed_stop_cases(&mut ledger, STOP_OFFSETS_MS.len());
    assert_eq!(stop_terminal_of(ledger, Ok(())), StopTerminal::Narrowed);
}

#[test]
fn stop_verdict_precludes_only_a_first_case_s1_seal() {
    let not_attempted = || Err(anyhow::anyhow!("wp7-stopN: no joint feeds; not attempted"));
    let mut ledger = full_stop_ledger();
    link_no_feed(ledger.open(0), JointBranch::S1);
    assert_eq!(
        stop_terminal_of(ledger, not_attempted()),
        StopTerminal::Precluded {
            case: 0,
            cause: "s1-precluded",
            receipt: "no joint feeds with S1 seal (producers unlinked, zero installs)",
        }
    );
    // S1 after a linked case is a failure, not an environment.
    let mut ledger = full_stop_ledger();
    completed_stop_cases(&mut ledger, 1);
    link_no_feed(ledger.open(1), JointBranch::S1);
    assert!(matches!(
        stop_terminal_of(ledger, not_attempted()),
        StopTerminal::NoFeed {
            case: 1,
            cause: "s1-precluded",
            ..
        }
    ));
    // A narrowed run's first case is not the matrix's first case.
    let mut ledger = StopLedger::default();
    ledger.select(vec![0], vec![0]);
    link_no_feed(ledger.open(0), JointBranch::S1);
    assert!(matches!(
        stop_terminal_of(ledger, not_attempted()),
        StopTerminal::NoFeed { case: 0, .. }
    ));
    // The unattributed default never precludes.
    let mut ledger = full_stop_ledger();
    link_no_feed(ledger.open(0), JointBranch::Unattributed);
    assert!(matches!(
        stop_terminal_of(ledger, not_attempted()),
        StopTerminal::NoFeed {
            case: 0,
            cause: "no-feeds-unattributed",
            ..
        }
    ));
}

#[test]
fn stop_verdict_wedge_is_only_a_terminal_check_failure() {
    let mut ledger = full_stop_ledger();
    completed_stop_cases(&mut ledger, 2);
    let mut wedged = healthy_stop_outcome_at(5);
    wedged.finish = "unpublished".to_string();
    let result = judge_stop_case(&mut ledger, 2, wedged);
    assert_eq!(
        stop_terminal_of(ledger, result),
        StopTerminal::Wedge { case: 2 }
    );
    // An earlier failing check is a case failure even when the finish
    // also wedged.
    let mut ledger = full_stop_ledger();
    let mut at_q = healthy_stop_outcome_at(0);
    at_q.api_a = 1;
    at_q.finish = "unpublished".to_string();
    let result = judge_stop_case(&mut ledger, 0, at_q);
    assert!(matches!(
        stop_terminal_of(ledger, result),
        StopTerminal::CaseFailed {
            case: Some(0),
            stage: "check",
            check: Some(StopCheck::AtQ),
            ..
        }
    ));
}

#[test]
fn stop_verdict_names_setup_and_drive_failures() {
    let error = || Err(anyhow::anyhow!("setup broke"));
    assert!(matches!(
        stop_terminal_of(StopLedger::default(), error()),
        StopTerminal::CaseFailed {
            case: None,
            stage: "setup",
            check: None,
            ..
        }
    ));
    let mut ledger = full_stop_ledger();
    ledger.open(0);
    assert!(matches!(
        stop_terminal_of(ledger, error()),
        StopTerminal::CaseFailed {
            case: Some(0),
            stage: "setup",
            ..
        }
    ));
    let mut ledger = full_stop_ledger();
    ledger.open(0).link(&JointBranch::Linked, LINKED_JOIN);
    match stop_terminal_of(ledger, error()) {
        StopTerminal::CaseFailed {
            case: Some(0),
            stage: "drive",
            check: None,
            error,
        } => assert_eq!(error, "setup broke"),
        other => panic!("a linked case without an outcome failed in its drive: {other:?}"),
    }
}

#[test]
#[should_panic(expected = "opens only after the previous case completed")]
fn stop_ledger_refuses_a_case_after_an_unfinished_one() {
    let mut ledger = full_stop_ledger();
    ledger.open(0).link(&JointBranch::Linked, LINKED_JOIN);
    ledger.open(1);
}

#[test]
#[should_panic(expected = "only a linked case collects an outcome")]
fn stop_ledger_refuses_an_outcome_on_a_no_feed_case() {
    let mut ledger = full_stop_ledger();
    let case = ledger.open(0);
    case.link(&JointBranch::S1, StopJoin::default());
    case.collect(healthy_stop_outcome_at(0));
}

#[test]
#[should_panic(expected = "the outcome belongs to the case's offset")]
fn stop_ledger_refuses_an_outcome_from_another_offset() {
    let mut ledger = full_stop_ledger();
    let case = ledger.open(0);
    case.link(&JointBranch::Linked, LINKED_JOIN);
    case.collect(healthy_stop_outcome_at(20));
}

#[test]
#[should_panic(expected = "carries the evidence it sampled")]
fn stop_ledger_refuses_a_no_feed_terminal_without_its_probe() {
    let mut ledger = full_stop_ledger();
    ledger.open(0).link(&JointBranch::Unattributed, SPENT_JOIN);
    let _ = stop_terminal_of(ledger, Err(anyhow::anyhow!("not attempted")));
}

#[test]
#[should_panic(expected = "only a no-feed case carries a no-feed probe")]
fn stop_ledger_refuses_a_probe_on_a_linked_case() {
    let mut ledger = full_stop_ledger();
    let case = ledger.open(0);
    case.link(&JointBranch::Linked, LINKED_JOIN);
    case.note_no_feed(NoFeedProbe {
        joint_feeds: 0,
        journal_linked: true,
        backstop_routed: 0,
        birth_capacity: None,
        drive: String::new(),
        gaps: Vec::new(),
        no_receipt: 0,
        partition: 0,
        shed: 0,
        foreign_shed: 0,
        fallback: 0,
    });
}

#[test]
#[should_panic(expected = "linked once")]
fn stop_ledger_refuses_a_second_linkage_decision() {
    let mut ledger = full_stop_ledger();
    let case = ledger.open(0);
    case.link(&JointBranch::Linked, LINKED_JOIN);
    case.link(&JointBranch::S1, StopJoin::default());
}

/// The matrix cell prints its record on every return path: the body
/// runs the matrix into a result (no `?`), builds the record from the
/// ledger, prints its line, then returns the result. The pin reads the
/// cell above its own body and strips line comments.
#[test]
fn stop_cell_prints_its_record_before_returning() {
    let source = crate::test_support::split_sources::read(
        "src/inventory/joint_stop_races_privileged_tests.rs",
    );
    let head = source
        .split_once("fn stop_cell_prints_its_record_before_returning(")
        .expect("the pin keeps its name")
        .0;
    let body = head
        .split_once("fn privileged_joint_stop_after_last_waiter_resolves_publishes_final_lp64(")
        .expect("the cell keeps its name")
        .1
        .split_once("\n}\n")
        .expect("top-level fns close at column 0")
        .0;
    let code: Vec<&str> = body
        .lines()
        .map(|line| line.split("//").next().unwrap_or("").trim())
        .filter(|line| !line.is_empty())
        .collect();
    assert_eq!(
        code,
        [
            ") -> Result<()> {",
            "let mut ledger = StopLedger::default();",
            "let result = run_stop_matrix(&mut ledger);",
            "let record = ledger.finish(&result);",
            "eprintln!(\"\\n{}\", stop_verdict_line(&record));",
            "result",
        ],
        "the cell prints its record on every path"
    );
}
