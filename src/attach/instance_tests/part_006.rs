
/// Birth marker: an exec before closure publishes nothing; the first exec
/// after the mint publishes READY with the minted generation and one
/// admission, and the next call carries the same exec ID.
#[test]
#[ignore = "privileged: birth marker exec after closure publishes READY"]
fn privileged_journal_marker_exec_after_closure_publishes_ready() -> Result<()> {
    if env!("P11SCOPE_BIRTH_MARKER_ENABLED") != "1" {
        assert_marker_absent_from_detailed()?;
        return Ok(());
    }
    let CmdSetup {
        _directory,
        provider,
        mut target,
    } = spawn_cmd_target()?;
    let pid = target.pid();
    let (_view, pins, plan, _key) = pin_and_plan(pid, &provider, &["C_GetSlotInfo"])?;
    let mut harness = Harness::start(&plan, pid, &pins)?;
    ensure!(
        harness.session.instance_maps().attach_cell()? == 0,
        "a fresh session must not have minted a closure"
    );
    target.command(b'c')?;
    single_join(&pump_until(&mut harness, &target, 1)?)?;
    let before = harness.take_images();
    ensure!(before.len() == 1, "one call, one image");
    // Pre-closure twin: an exec with no minted generation publishes
    // nothing and spends nothing.
    let ready = target.command(b'e')?;
    ensure!(ready.starts_with("READY"), "owned exec ledger: {ready}");
    let pre = proc_record_of(&harness, &target)?;
    ensure!(
        marker_word_of(&pre) == 0,
        "a pre-closure exec must leave word 0 or no row: {}",
        marker_summary(&pre)
    );
    let control = admission_of(&harness)?;
    ensure!(
        control.spent == 0 && control.failed == 0,
        "a pre-closure exec must spend nothing: {control:?}"
    );
    // Closure, then the exec under test.
    let minted = harness.session.instance_maps().mint_attach_generation()?;
    ensure!(
        harness.session.instance_maps().attach_cell()? == minted,
        "the mint must land in the attach cell"
    );
    let ready = target.command(b'e')?;
    ensure!(ready.starts_with("READY"), "owned exec ledger: {ready}");
    let row = proc_record_of(&harness, &target)?;
    let exec = ready_exec_of(&row, "a post-closure exec")?;
    ensure!(
        row.map(|row| row.exec_attach_gen) == Some(minted),
        "READY must name the minted closure: {} minted {minted}",
        marker_summary(&row)
    );
    let control = admission_of(&harness)?;
    ensure!(
        control.spent == 1 && control.failed == 0,
        "one exec, one admission: {control:?}"
    );
    // The first call after the exec carries the published exec ID.
    target.command(b'c')?;
    single_join(&pump_until(&mut harness, &target, 1)?)?;
    let images = harness.take_images();
    ensure!(images.len() == 1, "one call, one image");
    ensure!(
        images[0].exec_id == exec,
        "the post-exec call must carry the published exec id: call {} marker {exec}",
        images[0].exec_id
    );
    ensure!(
        exec > before[0].exec_id,
        "the exec must advance the exec id: {exec} <= {}",
        before[0].exec_id
    );
    let counters = harness.session.instance_maps().counters()?;
    eprintln!(
        "MARKER_EXEC exec={exec} minted={minted} control={control:?} \
         counters={counters:?} scans={:?}",
        harness.scan
    );
    ensure!(harness.false_joins().is_empty());
    ensure!(counters.faults == 0 && harness.misses == 0);
    ensure!(harness.session.instance_maps().sticky()? == 0);
    Ok(())
}

/// Birth marker: a non-leader exec gives the fresh leader its own READY
/// row with one admission and no latch. Post-exec calls stay untraced
/// (the neighbor detachment gate pins that bound), so this cell reads the
/// row, never events.
#[test]
#[ignore = "privileged: birth marker non-leader exec creates a fresh READY row"]
fn privileged_journal_marker_nonleader_exec_creates_fresh_ready_row() -> Result<()> {
    if env!("P11SCOPE_BIRTH_MARKER_ENABLED") != "1" {
        assert_marker_absent_from_detailed()?;
        return Ok(());
    }
    let CmdSetup {
        _directory,
        provider,
        mut target,
    } = spawn_cmd_target()?;
    let pid = target.pid();
    let (_view, pins, plan, _key) = pin_and_plan(pid, &provider, &["C_GetSlotInfo"])?;
    let harness = Harness::start(&plan, pid, &pins)?;
    let minted = harness.session.instance_maps().mint_attach_generation()?;
    let control = admission_of(&harness)?;
    ensure!(
        control.spent == 0 && control.failed == 0,
        "the mint spends nothing: {control:?}"
    );
    let ready = target.command(b'E')?;
    let fields: Vec<_> = ready.split_whitespace().collect();
    ensure!(
        fields.len() >= 2 && fields[0] == "READY" && fields[1] == pid.to_string(),
        "not the same process after nonleader exec: {ready}"
    );
    let row = proc_record_of(&harness, &target)?;
    let exec = ready_exec_of(&row, "the fresh leader")?;
    ensure!(
        row.map(|row| row.exec_attach_gen) == Some(minted),
        "the fresh row must name the minted closure: {} minted {minted}",
        marker_summary(&row)
    );
    let control = admission_of(&harness)?;
    ensure!(
        control.spent == 1 && control.failed == 0,
        "one fresh leader, one admission: {control:?}"
    );
    let counters = harness.session.instance_maps().counters()?;
    eprintln!(
        "MARKER_NONLEADER_EXEC exec={exec} minted={minted} control={control:?} \
         counters={counters:?} scans={:?}",
        harness.scan
    );
    ensure!(harness.false_joins().is_empty());
    ensure!(counters.faults == 0 && harness.misses == 0);
    ensure!(harness.session.instance_maps().sticky()? == 0);
    Ok(())
}

/// Birth marker DIRTY-first twin under Scope::Cgroup: after an exec, a
/// cgroup gap, and re-entry, a non-leader exec gives the fresh leader its
/// own READY row with a second admission. The old leader's task_struct,
/// and its DIRTY row, is discarded; in effect the process recovers by
/// re-execing from a thread. Reads the row after the exec, never events.
/// The private cgroup is removed at the end.
#[test]
#[ignore = "privileged: birth marker dirty non-leader exec publishes fresh READY"]
fn privileged_journal_marker_dirty_nonleader_exec_publishes_fresh_ready() -> Result<()> {
    if env!("P11SCOPE_BIRTH_MARKER_ENABLED") != "1" {
        assert_marker_absent_from_detailed()?;
        return Ok(());
    }
    let CmdSetup {
        _directory,
        provider,
        mut target,
    } = spawn_cmd_target()?;
    let pid = target.pid();
    let home = current_cgroup(pid)?;
    let group = MarkerCgroup::create("dirty-exec")?;
    group.move_in(pid)?;
    let scope = crate::scope::cgroup(&group.path)?;
    let (_view, pins, plan, _key) = pin_and_plan(pid, &provider, &["C_GetSlotInfo"])?;
    let mut harness = Harness::start_cgroup(&plan, &scope, &pins)?;
    let minted = harness.session.instance_maps().mint_attach_generation()?;
    let ready = target.command(b'e')?;
    ensure!(ready.starts_with("READY"), "owned exec ledger: {ready}");
    let row = proc_record_of(&harness, &target)?;
    let old = ready_exec_of(&row, "the in-scope exec")?;
    ensure!(
        row.map(|row| row.exec_attach_gen) == Some(minted),
        "READY must name the minted closure: {} minted {minted}",
        marker_summary(&row)
    );
    // One call outside the cgroup dirties without charging: the row is READY.
    move_process_to(pid, &home)?;
    target.command(b'c')?;
    let dirtied = proc_record_of(&harness, &target)?;
    ensure!(
        marker_word_of(&dirtied) == journal_marker::MARKER_DIRTY,
        "an out-of-cgroup call must dirty: {}",
        marker_summary(&dirtied)
    );
    let control = admission_of(&harness)?;
    ensure!(
        control.spent == 1 && control.failed == 0,
        "dirtying READY charges nothing: {control:?}"
    );
    // Back inside: a call still joins (S1 continues) and keeps DIRTY.
    group.move_in(pid)?;
    target.command(b'c')?;
    single_join(&pump_until(&mut harness, &target, 1)?)?;
    let reentered = proc_record_of(&harness, &target)?;
    ensure!(
        marker_word_of(&reentered) == journal_marker::MARKER_DIRTY,
        "re-entry must not clear DIRTY: {}",
        marker_summary(&reentered)
    );
    // The non-leader exec under test: a fresh READY row, one more admission.
    let ready = target.command(b'E')?;
    let fields: Vec<_> = ready.split_whitespace().collect();
    ensure!(
        fields.len() >= 2 && fields[0] == "READY" && fields[1] == pid.to_string(),
        "not the same process after nonleader exec: {ready}"
    );
    let row = proc_record_of(&harness, &target)?;
    let exec = ready_exec_of(&row, "the fresh leader")?;
    ensure!(
        exec != old,
        "the fresh row must name a new exec: {exec} == {old}"
    );
    ensure!(
        row.map(|row| row.exec_attach_gen) == Some(minted),
        "the fresh row must name the minted closure: {} minted {minted}",
        marker_summary(&row)
    );
    let control = admission_of(&harness)?;
    ensure!(
        control.spent == 2 && control.failed == 0,
        "two admissions, one per leader: {control:?}"
    );
    let counters = harness.session.instance_maps().counters()?;
    eprintln!(
        "MARKER_DIRTY_NONLEADER_EXEC old={old} exec={exec} minted={minted} \
         control={control:?} counters={counters:?} scans={:?}",
        harness.scan
    );
    ensure!(harness.false_joins().is_empty());
    ensure!(counters.faults == 0 && harness.misses == 0);
    ensure!(harness.session.instance_maps().sticky()? == 0);
    // Teardown before rmdir: the retired session must not hold the cgroup.
    drop(harness);
    move_process_to(pid, &home)?;
    std::fs::remove_dir(&group.path).context("owned cgroup cleanup")?;
    Ok(())
}

/// Birth marker: a fork without exec publishes nothing. The reaped child
/// keeps no row (task storage dies with the task), every marker write
/// charges first, and the parent's row is untouched.
#[test]
#[ignore = "privileged: birth marker fork without exec publishes no READY"]
fn privileged_journal_marker_fork_without_exec_has_no_ready() -> Result<()> {
    if env!("P11SCOPE_BIRTH_MARKER_ENABLED") != "1" {
        assert_marker_absent_from_detailed()?;
        return Ok(());
    }
    let CmdSetup {
        _directory,
        provider,
        mut target,
    } = spawn_cmd_target()?;
    let (_view, pins, plan, _key) = pin_and_plan(target.pid(), &provider, &["C_GetSlotInfo"])?;
    let harness = Harness::start(&plan, target.pid(), &pins)?;
    let minted = harness.session.instance_maps().mint_attach_generation()?;
    ensure!(
        harness.session.instance_maps().attach_cell()? == minted,
        "the mint must land in the attach cell"
    );
    let parent_before = proc_record_of(&harness, &target)?;
    let control = admission_of(&harness)?;
    ensure!(
        control.spent == 0 && control.failed == 0,
        "the mint spends nothing: {control:?}"
    );
    let forked = target.command(b'f')?;
    ensure!(forked == "FORKED", "{forked}");
    let parent_after = proc_record_of(&harness, &target)?;
    ensure!(
        marker_word_of(&parent_after) == marker_word_of(&parent_before)
            && parent_after.map(|row| row.exec_attach_gen)
                == parent_before.map(|row| row.exec_attach_gen),
        "a fork must not touch the parent row: {} -> {}",
        marker_summary(&parent_before),
        marker_summary(&parent_after)
    );
    ensure!(
        marker_word_of(&parent_after) == 0,
        "the parent must have no READY without an exec: {}",
        marker_summary(&parent_after)
    );
    let control = admission_of(&harness)?;
    ensure!(
        control.spent == 0 && control.failed == 0,
        "a fork must charge nothing: {control:?}"
    );
    let counters = harness.session.instance_maps().counters()?;
    eprintln!(
        "MARKER_FORK control={control:?} counters={counters:?} scans={:?}",
        harness.scan
    );
    ensure!(harness.false_joins().is_empty());
    ensure!(counters.faults == 0 && harness.misses == 0);
    ensure!(harness.session.instance_maps().sticky()? == 0);
    Ok(())
}

/// Birth marker under Scope::Cgroup: an outsider that never enters the
/// private cgroup dirties its own absent row once no matter how often it
/// calls, and a later out-of-scope exec keeps DIRTY. The outsider is
/// spawned before attach, so it has no Stage A row: this is the only live
/// cell for the gap's reserve-then-create path, and it fails if that path
/// stops creating (no row), stops charging once (spent moves), or faults.
/// The in-scope twin joins clean. The private cgroup is removed at the end.
#[test]
#[ignore = "privileged: birth marker cgroup-outsider call creates a DIRTY row"]
fn privileged_journal_marker_cgroup_outsider_call_creates_dirty_row() -> Result<()> {
    if env!("P11SCOPE_BIRTH_MARKER_ENABLED") != "1" {
        assert_marker_absent_from_detailed()?;
        return Ok(());
    }
    let PairSetup {
        _directory,
        provider,
        mut inner,
        mut outer,
    } = spawn_pair_targets()?;
    let pid = inner.pid();
    let home = current_cgroup(pid)?;
    let group = MarkerCgroup::create("outsider")?;
    group.move_in(pid)?;
    let scope = crate::scope::cgroup(&group.path)?;
    let (_view, pins, plan, _key) = pin_and_plan(pid, &provider, &["C_GetSlotInfo"])?;
    let mut harness = Harness::start_cgroup(&plan, &scope, &pins)?;
    let minted = harness.session.instance_maps().mint_attach_generation()?;
    ensure!(
        harness.session.instance_maps().attach_cell()? == minted,
        "the mint must land in the attach cell"
    );
    ensure!(
        current_cgroup(outer.pid())? == home,
        "the outsider must never enter the private cgroup"
    );
    // Twin: the in-scope target joins, spending nothing and dirtying nothing.
    inner.command(b'c')?;
    single_join(&pump_until(&mut harness, &inner, 1)?)?;
    ensure!(
        marker_word_of(&proc_record_of(&harness, &inner)?) == 0,
        "in-scope calls never dirty"
    );
    ensure!(
        proc_record_of(&harness, &outer)?.is_none(),
        "the outsider must start rowless so the first call drives reserve-then-create"
    );
    // Two out-of-scope calls on the absent row: one DIRTY, one admission.
    outer.command(b'c')?;
    outer.command(b'c')?;
    let dirtied = proc_record_of(&harness, &outer)?;
    ensure!(
        marker_word_of(&dirtied) == journal_marker::MARKER_DIRTY,
        "out-of-scope calls must dirty the outsider row: {}",
        marker_summary(&dirtied)
    );
    let control = admission_of(&harness)?;
    ensure!(
        control.spent == 1 && control.failed == 0,
        "two calls, one admission: {control:?}"
    );
    // A later out-of-scope exec by the same leader keeps DIRTY and spends
    // nothing: it never reaches the birth path.
    let ready = outer.command(b'e')?;
    ensure!(ready.starts_with("READY"), "owned exec ledger: {ready}");
    let kept = proc_record_of(&harness, &outer)?;
    ensure!(
        marker_word_of(&kept) == journal_marker::MARKER_DIRTY,
        "an out-of-scope exec must not clear DIRTY: {}",
        marker_summary(&kept)
    );
    let control = admission_of(&harness)?;
    ensure!(
        control.spent == 1 && control.failed == 0,
        "a DIRTY exec spends nothing: {control:?}"
    );
    // The in-scope target still joins with a clean row.
    inner.command(b'c')?;
    single_join(&pump_until(&mut harness, &inner, 1)?)?;
    ensure!(
        marker_word_of(&proc_record_of(&harness, &inner)?) == 0,
        "in-scope calls never dirty"
    );
    let counters = harness.session.instance_maps().counters()?;
    eprintln!(
        "MARKER_CGROUP_OUTSIDER minted={minted} control={control:?} \
         counters={counters:?} scans={:?}",
        harness.scan
    );
    ensure!(harness.false_joins().is_empty());
    ensure!(counters.faults == 0 && harness.misses == 0);
    ensure!(harness.session.instance_maps().sticky()? == 0);
    // Teardown before rmdir: the retired session must not hold the cgroup.
    drop(harness);
    move_process_to(pid, &home)?;
    std::fs::remove_dir(&group.path).context("owned cgroup cleanup")?;
    Ok(())
}

/// Birth marker under Scope::Pid: an outsider sibling is never observed,
/// so it has no row, spends nothing and routes no call. Perf links bind to
/// the target and the kernel pid filter drops the rest, on every backend;
/// no outsider call ever reaches BPF. The in-scope target joins clean.
/// (No vfork child runs here, so the CLONE_VM-sharer exception is out of
/// scope for this cell.)
#[test]
#[ignore = "privileged: birth marker PID outsider stays unobserved"]
fn privileged_journal_marker_pid_outsider_stays_unobserved() -> Result<()> {
    if env!("P11SCOPE_BIRTH_MARKER_ENABLED") != "1" {
        assert_marker_absent_from_detailed()?;
        return Ok(());
    }
    let PairSetup {
        _directory,
        provider,
        mut inner,
        mut outer,
    } = spawn_pair_targets()?;
    let (_view, pins, plan, _key) = pin_and_plan(inner.pid(), &provider, &["C_GetSlotInfo"])?;
    let mut harness = Harness::start(&plan, inner.pid(), &pins)?;
    let minted = harness.session.instance_maps().mint_attach_generation()?;
    ensure!(
        harness.session.instance_maps().attach_cell()? == minted,
        "the mint must land in the attach cell"
    );
    // Twin: the in-scope target joins, spending nothing and dirtying nothing.
    inner.command(b'c')?;
    single_join(&pump_until(&mut harness, &inner, 1)?)?;
    ensure!(
        marker_word_of(&proc_record_of(&harness, &inner)?) == 0,
        "in-scope calls never dirty"
    );
    // Two outsider calls: no row, no admission, no routed call.
    outer.command(b'c')?;
    outer.command(b'c')?;
    let absent = proc_record_of(&harness, &outer)?;
    ensure!(
        absent.is_none(),
        "an unobserved outsider must have no row: {}",
        marker_summary(&absent)
    );
    let control = admission_of(&harness)?;
    ensure!(
        control.spent == 0 && control.failed == 0,
        "unobserved calls spend nothing: {control:?}"
    );
    let stray = pump_rounds(&mut harness, &inner, 10)?;
    ensure!(stray.is_empty(), "the outsider must route no call");
    // The in-scope target still joins with a clean row.
    inner.command(b'c')?;
    single_join(&pump_until(&mut harness, &inner, 1)?)?;
    ensure!(
        marker_word_of(&proc_record_of(&harness, &inner)?) == 0,
        "in-scope calls never dirty"
    );
    let counters = harness.session.instance_maps().counters()?;
    eprintln!(
        "MARKER_PID_OUTSIDER minted={minted} control={control:?} \
         counters={counters:?} scans={:?}",
        harness.scan
    );
    ensure!(harness.false_joins().is_empty());
    ensure!(counters.faults == 0 && harness.misses == 0);
    ensure!(harness.session.instance_maps().sticky()? == 0);
    Ok(())
}

/// Birth marker under Scope::Cgroup: READY after closure, then a move out
/// and one call stick DIRTY across the move back, another call, and a
/// later in-scope exec. The private cgroup is removed at the end.
#[test]
#[ignore = "privileged: birth marker cgroup gap sticks across re-entry and exec"]
fn privileged_journal_marker_cgroup_gap_sticks_across_reentry_and_exec() -> Result<()> {
    if env!("P11SCOPE_BIRTH_MARKER_ENABLED") != "1" {
        assert_marker_absent_from_detailed()?;
        return Ok(());
    }
    let CmdSetup {
        _directory,
        provider,
        mut target,
    } = spawn_cmd_target()?;
    let pid = target.pid();
    let home = current_cgroup(pid)?;
    let group = MarkerCgroup::create("gap")?;
    group.move_in(pid)?;
    let scope = crate::scope::cgroup(&group.path)?;
    let (_view, pins, plan, _key) = pin_and_plan(pid, &provider, &["C_GetSlotInfo"])?;
    let mut harness = Harness::start_cgroup(&plan, &scope, &pins)?;
    let minted = harness.session.instance_maps().mint_attach_generation()?;
    let ready = target.command(b'e')?;
    ensure!(ready.starts_with("READY"), "owned exec ledger: {ready}");
    let row = proc_record_of(&harness, &target)?;
    let exec = ready_exec_of(&row, "the in-scope exec")?;
    ensure!(
        row.map(|row| row.exec_attach_gen) == Some(minted),
        "READY must name the minted closure: {} minted {minted}",
        marker_summary(&row)
    );
    // One call outside the cgroup dirties without charging: the row is READY.
    move_process_to(pid, &home)?;
    target.command(b'c')?;
    let dirtied = proc_record_of(&harness, &target)?;
    ensure!(
        marker_word_of(&dirtied) == journal_marker::MARKER_DIRTY,
        "an out-of-cgroup call must dirty: {}",
        marker_summary(&dirtied)
    );
    let control = admission_of(&harness)?;
    ensure!(
        control.spent == 1 && control.failed == 0,
        "dirtying READY charges nothing: {control:?}"
    );
    // Back inside: a call still joins (S1 continues) and keeps DIRTY.
    group.move_in(pid)?;
    target.command(b'c')?;
    single_join(&pump_until(&mut harness, &target, 1)?)?;
    let reentered = proc_record_of(&harness, &target)?;
    ensure!(
        marker_word_of(&reentered) == journal_marker::MARKER_DIRTY,
        "re-entry must not clear DIRTY: {}",
        marker_summary(&reentered)
    );
    // A later in-scope exec keeps DIRTY and spends nothing.
    let ready = target.command(b'e')?;
    ensure!(ready.starts_with("READY"), "owned exec ledger: {ready}");
    let kept = proc_record_of(&harness, &target)?;
    ensure!(
        marker_word_of(&kept) == journal_marker::MARKER_DIRTY,
        "an in-scope exec must not clear DIRTY: {}",
        marker_summary(&kept)
    );
    let control = admission_of(&harness)?;
    ensure!(
        control.spent == 1 && control.failed == 0,
        "sticky DIRTY spends nothing more: {control:?}"
    );
    let counters = harness.session.instance_maps().counters()?;
    eprintln!(
        "MARKER_CGROUP_GAP exec={exec} minted={minted} control={control:?} \
         counters={counters:?} scans={:?}",
        harness.scan
    );
    ensure!(harness.false_joins().is_empty());
    ensure!(counters.faults == 0 && harness.misses == 0);
    ensure!(harness.session.instance_maps().sticky()? == 0);
    // Teardown before rmdir: the retired session must not hold the cgroup.
    drop(harness);
    move_process_to(pid, &home)?;
    std::fs::remove_dir(&group.path).context("owned cgroup cleanup")?;
    Ok(())
}

/// Birth marker return-side twin: one provider call held inside the
/// provider while the process leaves the cgroup dirties on return, with no
/// other call in between. The same held call released in scope leaves READY.
#[test]
#[ignore = "privileged: birth marker return outside scope dirties"]
fn privileged_journal_marker_return_outside_scope_dirties() -> Result<()> {
    if env!("P11SCOPE_BIRTH_MARKER_ENABLED") != "1" {
        assert_marker_absent_from_detailed()?;
        return Ok(());
    }
    let CmdSetup {
        _directory,
        provider,
        mut target,
    } = spawn_cmd_target()?;
    let pid = target.pid();
    let home = current_cgroup(pid)?;
    let group = MarkerCgroup::create("return")?;
    group.move_in(pid)?;
    let scope = crate::scope::cgroup(&group.path)?;
    let (_view, pins, plan, _key) = pin_and_plan(pid, &provider, &["C_GetSlotInfo"])?;
    let mut harness = Harness::start_cgroup(&plan, &scope, &pins)?;
    let minted = harness.session.instance_maps().mint_attach_generation()?;
    let ready = target.command(b'e')?;
    ensure!(ready.starts_with("READY"), "owned exec ledger: {ready}");
    let row = proc_record_of(&harness, &target)?;
    let exec = ready_exec_of(&row, "the in-scope exec")?;
    ensure!(
        row.map(|row| row.exec_attach_gen) == Some(minted),
        "READY must name the minted closure: {} minted {minted}",
        marker_summary(&row)
    );
    let published = journal_marker::ready_word(exec);
    // Healthy twin: hold and release inside the scope; the word never moves.
    let held = target.command(b'b')?;
    ensure!(held == "HELD", "{held}");
    ensure!(
        marker_word_of(&proc_record_of(&harness, &target)?) == published,
        "an in-scope entry must not mark"
    );
    let unheld = target.command(b'u')?;
    ensure!(unheld.starts_with("UNHELD"), "{unheld}");
    ensure!(
        marker_word_of(&proc_record_of(&harness, &target)?) == published,
        "an in-scope return must not mark"
    );
    single_join(&pump_until(&mut harness, &target, 1)?)?;
    let images = harness.take_images();
    ensure!(
        images.len() == 1 && images[0].exec_id == exec,
        "the released call must carry the published exec id"
    );
    // The return under test: hold in scope, release outside it.
    let held = target.command(b'b')?;
    ensure!(held == "HELD", "{held}");
    move_process_to(pid, &home)?;
    let unheld = target.command(b'u')?;
    ensure!(unheld.starts_with("UNHELD"), "{unheld}");
    let marked = proc_record_of(&harness, &target)?;
    ensure!(
        marker_word_of(&marked) == journal_marker::MARKER_DIRTY,
        "an out-of-scope return must dirty: {}",
        marker_summary(&marked)
    );
    let control = admission_of(&harness)?;
    ensure!(
        control.spent == 1 && control.failed == 0,
        "the return charged nothing: {control:?}"
    );
    // The discarded return emitted no call, and the ledger shows the held
    // call as the only one between the hold and the release: only the
    // return path can have marked it.
    let stray = pump_rounds(&mut harness, &target, 10)?;
    ensure!(
        stray.is_empty(),
        "the out-of-scope return must emit no call"
    );
    let ledger = &target.ledger;
    ensure!(
        ledger.len() >= 2
            && ledger[ledger.len() - 2] == "HELD"
            && ledger[ledger.len() - 1].starts_with("UNHELD"),
        "no other call ran between the hold and the release"
    );
    let counters = harness.session.instance_maps().counters()?;
    eprintln!(
        "MARKER_RETURN_OUTSIDE_SCOPE exec={exec} minted={minted} control={control:?} \
         counters={counters:?} scans={:?}",
        harness.scan
    );
    ensure!(harness.false_joins().is_empty());
    ensure!(counters.faults == 0 && harness.misses == 0);
    ensure!(harness.session.instance_maps().sticky()? == 0);
    // Teardown before rmdir: the retired session must not hold the cgroup.
    drop(harness);
    move_process_to(pid, &home)?;
    std::fs::remove_dir(&group.path).context("owned cgroup cleanup")?;
    Ok(())
}

/// Birth marker abandoned-call twin: a provider call held inside the
/// provider while its thread is cancelled dirties at thread exit, with no
/// other call in between. The same held call released normally leaves
/// READY. The process keeps running throughout; the private cgroup is
/// removed at the end.
#[test]
#[ignore = "privileged: birth marker abandoned call at thread exit dirties"]
fn privileged_journal_marker_abandoned_call_at_thread_exit_dirties() -> Result<()> {
    if env!("P11SCOPE_BIRTH_MARKER_ENABLED") != "1" {
        assert_marker_absent_from_detailed()?;
        return Ok(());
    }
    let CmdSetup {
        _directory,
        provider,
        mut target,
    } = spawn_cmd_target()?;
    let pid = target.pid();
    let home = current_cgroup(pid)?;
    let group = MarkerCgroup::create("abandoned")?;
    group.move_in(pid)?;
    let scope = crate::scope::cgroup(&group.path)?;
    let (_view, pins, plan, _key) = pin_and_plan(pid, &provider, &["C_GetSlotInfo"])?;
    let mut harness = Harness::start_cgroup(&plan, &scope, &pins)?;
    let minted = harness.session.instance_maps().mint_attach_generation()?;
    let ready = target.command(b'e')?;
    ensure!(ready.starts_with("READY"), "owned exec ledger: {ready}");
    let row = proc_record_of(&harness, &target)?;
    let exec = ready_exec_of(&row, "the in-scope exec")?;
    ensure!(
        row.map(|row| row.exec_attach_gen) == Some(minted),
        "READY must name the minted closure: {} minted {minted}",
        marker_summary(&row)
    );
    let published = journal_marker::ready_word(exec);
    // Healthy twin: hold and release in scope; the word never moves.
    let held = target.command(b'b')?;
    ensure!(held == "HELD", "{held}");
    let unheld = target.command(b'u')?;
    ensure!(unheld.starts_with("UNHELD"), "{unheld}");
    ensure!(
        marker_word_of(&proc_record_of(&harness, &target)?) == published,
        "a returned call must not mark"
    );
    single_join(&pump_until(&mut harness, &target, 1)?)?;
    // The call under test: hold in scope, then cancel the holding thread.
    // The process keeps running; thread exit reclaims the live START.
    let held = target.command(b'b')?;
    ensure!(held == "HELD", "{held}");
    let cancelled = target.command(b'K')?;
    ensure!(cancelled.starts_with("CANCELLED"), "{cancelled}");
    let marked = proc_record_of(&harness, &target)?;
    ensure!(
        marker_word_of(&marked) == journal_marker::MARKER_DIRTY,
        "a call abandoned at thread exit must dirty: {}",
        marker_summary(&marked)
    );
    let control = admission_of(&harness)?;
    ensure!(
        control.spent == 1 && control.failed == 0,
        "the abandoned call charged nothing: {control:?}"
    );
    // The abandoned call emitted no completion, and the ledger shows the
    // held call as the only one between the hold and the cancel: only the
    // thread-exit path can have marked it.
    let stray = pump_rounds(&mut harness, &target, 10)?;
    ensure!(stray.is_empty(), "the abandoned call must emit no call");
    let ledger = &target.ledger;
    ensure!(
        ledger.len() >= 2
            && ledger[ledger.len() - 2] == "HELD"
            && ledger[ledger.len() - 1].starts_with("CANCELLED"),
        "no other call ran between the hold and the cancel"
    );
    let counters = harness.session.instance_maps().counters()?;
    eprintln!(
        "MARKER_ABANDONED_CALL exec={exec} minted={minted} control={control:?} \
         counters={counters:?} scans={:?}",
        harness.scan
    );
    ensure!(harness.false_joins().is_empty());
    ensure!(counters.faults == 0 && harness.misses == 0);
    ensure!(harness.session.instance_maps().sticky()? == 0);
    // Teardown before rmdir: the retired session must not hold the cgroup.
    drop(harness);
    move_process_to(pid, &home)?;
    std::fs::remove_dir(&group.path).context("owned cgroup cleanup")?;
    Ok(())
}

/// The production live birth-row read's marker word for the target,
/// or `None` when the kernel holds no row at all. A short row is a
/// hard error: native rows are always complete.
fn live_birth_word_of(
    harness: &Harness,
    binding: &crate::discovery::engine::inventory_coordinator::semantics::SemanticCallerBinding,
) -> Result<Option<u64>> {
    use crate::attach::{BirthRowError, BirthRowReader};
    let maps = harness.session.instance_maps();
    let mut rows = crate::attach::LiveBirthRows::over(&maps, binding);
    match rows.read_marker_row() {
        Ok(record) => Ok(Some(record.journal_bootstrap)),
        Err(BirthRowError::Absent) => Ok(None),
        Err(BirthRowError::Unreadable) => Err(anyhow!("a live birth row lookup failed")),
        Err(BirthRowError::Short) => Err(anyhow!("a live birth row is never short")),
    }
}

/// Birth marker, ordinary capture: with no closure minted (the
/// generation-0 seal of a capture without the per-key-tracking
/// opt-in), a post-seal exec leaves the target's marker word
/// unpublished (word 0, generation 0) and spends no admission — and
/// the birth observation mints a witness only for a READY word
/// naming the admitted exec, so no birth witness can mint. The
/// production live birth-row read reports no row before the exec and
/// the unpublished word after it, then returns the READY row under a
/// minted closure in the live-read control, proving it reads live
/// row state rather than a stubbed reader.
#[test]
#[ignore = "privileged: birth marker ordinary capture mints no birth"]
fn privileged_journal_marker_ordinary_capture_mints_no_birth() -> Result<()> {
    use crate::discovery::caller_registry::{CallerId, ModuleKey};
    use crate::discovery::engine::inventory_coordinator::semantics::SemanticCallerBinding;
    if env!("P11SCOPE_BIRTH_MARKER_ENABLED") != "1" {
        assert_marker_absent_from_detailed()?;
        return Ok(());
    }
    let CmdSetup {
        _directory,
        provider,
        mut target,
    } = spawn_cmd_target()?;
    let pid = target.pid();
    let (_view, pins, plan, key) = pin_and_plan(pid, &provider, &["C_GetSlotInfo"])?;
    let mut harness = Harness::start(&plan, pid, &pins)?;
    ensure!(
        harness.session.instance_maps().attach_cell()? == 0,
        "an ordinary capture seals with generation 0"
    );
    // One joined call proves the hooks observe before the exec.
    target.command(b'c')?;
    single_join(&pump_until(&mut harness, &target, 1)?)?;
    let before = harness.take_images();
    ensure!(before.len() == 1, "one call, one image");
    let domain = harness
        .session
        .native_domain()
        .context("the live session owns its native domain")?;
    // The binding carries the live custody, domain and image; the
    // production row read uses its pin, nothing else.
    let binding = SemanticCallerBinding::scripted(
        CallerId(0),
        ModuleKey::physical(
            key.device.major,
            key.device.minor,
            key.inode,
            None,
            &provider.display().to_string(),
        ),
        domain,
        before[0],
        target.pin.clone(),
    );
    // No row exists before the exec; the exec's hook creates it.
    let pre = live_birth_word_of(&harness, &binding)?;
    ensure!(
        pre.is_none(),
        "before the exec the kernel holds no row: {pre:?}"
    );
    // Post-seal exec on the ordinary lane: the hooks stop at the
    // gated read and the word stays unpublished.
    let ready = target.command(b'e')?;
    ensure!(ready.starts_with("READY"), "owned exec ledger: {ready}");
    ensure!(
        harness.session.instance_maps().attach_cell()? == 0,
        "the ordinary seal still holds generation 0 after the exec"
    );
    let row = proc_record_of(&harness, &target)?;
    ensure!(
        row.map(|row| (row.journal_bootstrap, row.exec_attach_gen)) == Some((0, 0)),
        "an ordinary post-seal exec must publish no READY row: {}",
        marker_summary(&row)
    );
    let control = admission_of(&harness)?;
    ensure!(
        control.spent == 0 && control.failed == 0,
        "an ordinary post-seal exec must spend nothing: {control:?}"
    );
    let post = live_birth_word_of(&harness, &binding)?;
    ensure!(
        post == Some(0),
        "after the exec the live marker word is still unpublished: {post:?}"
    );
    // Live-read control on the same session: mint, re-exec, and run
    // the same production read. The row publishes READY under the
    // minted closure, so the read must return it.
    let minted = harness.session.instance_maps().mint_attach_generation()?;
    let ready = target.command(b'e')?;
    ensure!(ready.starts_with("READY"), "owned exec ledger: {ready}");
    let row = proc_record_of(&harness, &target)?;
    let exec = ready_exec_of(&row, "the post-closure control exec")?;
    ensure!(
        row.map(|row| row.exec_attach_gen) == Some(minted),
        "READY must name the minted closure: {} minted {minted}",
        marker_summary(&row)
    );
    let control = admission_of(&harness)?;
    ensure!(
        control.spent == 1 && control.failed == 0,
        "one control exec, one admission: {control:?}"
    );
    let reread = {
        let maps = harness.session.instance_maps();
        crate::attach::LiveBirthRows::over(&maps, &binding).read_marker_row()
    };
    let reread =
        reread.map_err(|error| anyhow!("the control row must read back live: {error:?}"))?;
    ensure!(
        journal_marker::read_word(reread.journal_bootstrap)
            == journal_marker::MarkerRead::Ready(exec)
            && reread.exec_attach_gen == minted,
        "the production live read must return the published READY row"
    );
    let counters = harness.session.instance_maps().counters()?;
    eprintln!(
        "MARKER_ORDINARY exec={exec} minted={minted} control={control:?} \
         counters={counters:?} scans={:?}",
        harness.scan
    );
    ensure!(harness.false_joins().is_empty());
    ensure!(counters.faults == 0 && harness.misses == 0);
    ensure!(harness.session.instance_maps().sticky()? == 0);
    Ok(())
}
