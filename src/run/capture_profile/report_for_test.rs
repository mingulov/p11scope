//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Test route: publishes the report of a live engine and session through the
//! terminal publisher of `profile`, so that a cell which drives discovery by
//! hand judges the same file a user gets.

use super::super::*;
use super::terminal::run_terminal;

/// Ends the capture of `engine` and `session` and returns the `-o` report.
pub(crate) fn publish_profile_report_for_test(
    engine: &mut Engine,
    session: &mut Session,
    scope: &Scope,
    path: &Path,
) -> Result<serde_json::Value> {
    let policy = session.capture_policy();
    let domain = session.events_domain();
    let mut state = semantics::State::for_capture(engine.plan(), policy, domain.clone());
    let mut tracker = process::Tracker::for_producer(domain, process::PRODUCER_HISTORY_LIMIT);
    let mut malformed_records = 0;
    let mut scheduling = SchedulingAccumulator::default();
    let mut stdout = crate::sink::SinkWriter::new(crate::sink::StdoutInner::File(
        std::fs::File::create("/dev/null")?,
    ))?;
    let mut stdout_open = true;
    let mut owned = None;
    let mut output = Some(AtomicFile::create(path).map_err(anyhow::Error::msg)?);
    let mut collection = metrics::CaptureCollection::new(None);
    run_terminal(
        &mut (
            engine,
            session,
            &mut owned,
            &mut stdout,
            &mut stdout_open,
            &mut output,
            &mut collection,
        ),
        &mut CaptureConsumers {
            state: &mut state,
            tracker: &mut tracker,
            tracer: None,
            malformed_records: &mut malformed_records,
            scheduling: &mut scheduling,
            stop_quiescence: Default::default(),
        },
        scope,
        true,
        policy,
        "profile",
        None,
        crate::clock::now(),
        SystemTime::now(),
        Duration::from_secs(1),
        &LiveDisplay { terminal: false },
        &None,
        &|| {},
        CaptureEnd::DurationExpired,
        crate::attach::monotonic_ns(),
        None,
        None,
        &None,
        None,
        &mut None,
        false,
    )?;
    Ok(serde_json::from_slice(&std::fs::read(path)?)?)
}
