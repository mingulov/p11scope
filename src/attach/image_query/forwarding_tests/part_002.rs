
/// One live scan's preparation: the policy gate, both budget
/// checks, the watched clone, the domain, the proc custody
/// and the file slot forward in exactly that order, with
/// every refusal keeping its attribution. A dropped budget
/// check, a zeroed slot or a reordered gate changes the order
/// log, a call count or an exact forwarded value here.
#[test]
fn live_scan_prepare_forwards_in_exact_order() {
    use ImageQueryRefusal::*;
    use std::cell::{Cell, RefCell};
    struct Case {
        wants_hooks: bool,
        budget_fail_at: usize,
        watched: Option<(u32, u32)>,
        domain: Option<NativeDomainId>,
        proc_dir: Result<u32, u32>,
    }
    type PreparedRun = (
        Result<(u32, (u32, u32), NativeDomainId, u32), ImageQueryRefusal>,
        Vec<&'static str>,
    );
    fn run(case: &Case) -> PreparedRun {
        let log = RefCell::new(Vec::new());
        let budgets = Cell::new(0usize);
        let watched = case.watched;
        let domain = case.domain;
        let proc_dir = case.proc_dir;
        let result = live_scan_prepare(
            case.wants_hooks,
            || {
                log.borrow_mut().push("budget");
                budgets.set(budgets.get() + 1);
                if budgets.get() == case.budget_fail_at {
                    Err(Deadline)
                } else {
                    Ok(())
                }
            },
            || {
                log.borrow_mut().push("watched");
                watched
            },
            || {
                log.borrow_mut().push("domain");
                domain
            },
            || {
                log.borrow_mut().push("proc");
                proc_dir
            },
            |watched: &(u32, u32)| {
                log.borrow_mut().push("slot");
                watched.0
            },
        );
        (result, log.into_inner())
    }
    let domain = NativeDomainId::mint();
    let base = || Case {
        wants_hooks: true,
        budget_fail_at: usize::MAX,
        watched: Some((424_242, 111_111)),
        domain: Some(domain),
        proc_dir: Ok(777_777),
    };
    let mut case = base();
    case.wants_hooks = false;
    assert_eq!(
        run(&case),
        (Err(Policy), vec![]),
        "the policy gate refuses first"
    );
    let mut case = base();
    case.budget_fail_at = 1;
    assert_eq!(
        run(&case),
        (Err(Deadline), vec!["budget"]),
        "the first budget check refuses before any custody read"
    );
    let mut case = base();
    case.watched = None;
    assert_eq!(
        run(&case),
        (Err(Coverage), vec!["budget", "watched"]),
        "a missing watched file refuses Coverage"
    );
    let mut case = base();
    case.domain = None;
    assert_eq!(
        run(&case),
        (Err(Coverage), vec!["budget", "watched", "domain"]),
        "a missing domain refuses Coverage"
    );
    let mut case = base();
    case.proc_dir = Err(999);
    assert_eq!(
        run(&case),
        (Err(Custody), vec!["budget", "watched", "domain", "proc"]),
        "a proc custody failure refuses Custody"
    );
    let mut case = base();
    case.budget_fail_at = 2;
    assert_eq!(
        run(&case),
        (
            Err(Deadline),
            vec!["budget", "watched", "domain", "proc", "budget"]
        ),
        "the second budget check refuses after custody"
    );
    assert_eq!(
        run(&base()),
        (
            Ok((777_777, (424_242, 111_111), domain, 424_242)),
            vec!["budget", "watched", "domain", "proc", "budget", "slot"]
        ),
        "every prepared value forwards exactly"
    );
}

/// The receipt before/epoch/pidfd/window reads: values forward
/// exactly, failures refuse with their receipt reason.
#[test]
fn receipt_reads_forward_values_and_refuse_exactly() {
    use crate::semantic_capture::CurrentReceiptRefusal as Refusal;
    let domain = NativeDomainId::mint();
    let first = ImageIdentity {
        task_cookie: 111_111,
        exec_id: 1_000_001,
    };
    let second = ImageIdentity {
        task_cookie: 222_222,
        exec_id: 2_000_002,
    };
    let batch = ImageQueryBatch {
        domain,
        images: BTreeMap::from([(111_111, first), (222_222, second)]),
    };
    assert_eq!(receipt_before_image(&batch, 111_111), Ok(first));
    assert_eq!(receipt_before_image(&batch, 222_222), Ok(second));
    assert_eq!(receipt_before_image(&batch, 999_999), Err(Refusal::Epoch));
    let epochs = CompleteEpochs {
        local: 11,
        global: 22,
        fault: 33,
        sticky: 44,
        record_flags: 55,
    };
    assert_eq!(receipt_epoch_read(Ok::<_, u32>(epochs)), Ok(epochs));
    assert_eq!(
        receipt_epoch_read(Err::<CompleteEpochs, u32>(424_242)),
        Err(Refusal::Audit)
    );
    assert_eq!(receipt_pidfd(Ok::<i32, u32>(424_242)), Ok(424_242));
    assert_eq!(receipt_pidfd(Err::<i32, u32>(777)), Err(Refusal::Custody));
    let deadline = Instant::now() + Duration::from_secs(3600);
    let window = receipt_window(Ok::<_, u32>(ReadWindow::new(777, deadline).unwrap())).unwrap();
    assert_eq!(window.max_rows(), 777);
    assert_eq!(window.deadline(), deadline);
    assert_eq!(
        receipt_window(Err::<ReadWindow, u32>(999)).err(),
        Some(Refusal::Deadline)
    );
}

/// The query-refusal attribution the receipt bracket consumes:
/// only Unknown/Unstable degrade to Epoch and only Deadline/
/// Custody keep their names; every other refusal is Audit.
#[test]
fn semantic_receipt_query_refusal_decision_table() {
    use super::super::snapshot::semantic_receipt_query_refusal as map;
    use crate::semantic_capture::CurrentReceiptRefusal as Refusal;
    use ImageQueryRefusal::*;
    assert_eq!(map(Unknown), Refusal::Epoch);
    assert_eq!(map(Unstable), Refusal::Epoch);
    assert_eq!(map(Deadline), Refusal::Deadline);
    assert_eq!(map(Custody), Refusal::Custody);
    for refusal in [
        Policy, Coverage, Capacity, Exhausted, Stream, Empty, Fence, Present,
    ] {
        assert_eq!(
            map(refusal),
            Refusal::Audit,
            "{refusal:?} degrades to Audit"
        );
    }
}
