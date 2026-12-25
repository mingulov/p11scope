//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: crates/shared/scopekit-resultfile/src/lib.rs

use super::*;

/// Explicit end-of-stream for a buffered report sink: every `-o`
/// stream ends with a checked `finish` through the same
/// write-or-recover routine as mid-stream writes — drop never does
/// the last write (destructor flush errors are ignored). Buffered
/// sinks also carry a test-build drop guard; the
/// `every_buffered_report_sink_finishes_explicitly` test pins both
/// halves mechanically.
pub trait FinishReportStream {
    /// Flushes the buffered tail, saving through the shared routine
    /// on failure; marks the stream finished even when it fails (the
    /// error propagates, so only a never-attempted finish trips the
    /// drop guard).
    fn finish(&mut self) -> std::io::Result<()>;
}

/// A trace `-o` line sink that saves the partial report to the
/// recovery dir with the typed note when the file fails, instead of
/// losing it. The first write or flush failure re-saves the on-disk
/// prefix plus the unflushed tail and returns an I/O error of the
/// same kind carrying the standard typed line, so existing `?`
/// propagation prints it once with a nonzero exit and no call site
/// changes shape. Later failures return their own cause (one save,
/// one note). Best-effort prefix: a torn final flush may repeat up
/// to one buffered granule; without this save the whole prefix is
/// lost. Trace has no stdout rescue (stdout already carries every
/// line live), so nothing is suppressed. Every stream ends with an
/// explicit checked [`FinishReportStream::finish`]: drop never does
/// the last write.
pub struct TraceFileWriter<N: Names> {
    pub(super) names: PhantomData<N>,
    pub(super) inner: std::io::BufWriter<std::fs::File>,
    pub(super) dest: PathBuf,
    pub(super) saved: bool,
    /// Test-build drop-guard latch, set when `finish` is attempted
    /// (even when it fails): a sink dropped without `finish` is a
    /// lost-tail bug and fails the test loudly.
    #[cfg(any(test, feature = "test-hook"))]
    pub(super) finished: bool,
}

impl<N: Names> TraceFileWriter<N> {
    /// Wraps a begun `-o` file; `dest` names it in the typed note.
    /// The file starts empty in every stream origin, so the save
    /// always holds exactly this run's prefix. Private: production
    /// sinks are constructed only inside [`with_trace_file_sink`],
    /// so every stream ends with its checked finish.
    pub(super) fn new(inner: std::io::BufWriter<std::fs::File>, dest: PathBuf) -> Self {
        Self {
            names: PhantomData,
            inner,
            dest,
            saved: false,
            #[cfg(any(test, feature = "test-hook"))]
            finished: false,
        }
    }

    /// Test-only direct construction for the writer unit table (fault
    /// points below the scope layer). Production uses the scope.
    #[cfg(any(test, feature = "test-hook"))]
    pub fn new_for_tests(inner: std::io::BufWriter<std::fs::File>, dest: PathBuf) -> Self {
        Self::new(inner, dest)
    }

    /// Saves the partial report once and builds an I/O error of the
    /// same kind carrying the typed line; later failures return their
    /// own cause unchanged. The stage label stays with the caller's
    /// context (generic writers need it too), so the saved cause is
    /// the raw I/O error text. `in_flight` is the rejected input on a
    /// write failure (empty on flush): without it the in-flight line
    /// would be lost although it was handed to the sink.
    pub(super) fn noted_error(
        &mut self,
        in_flight: &[u8],
        cause: std::io::Error,
    ) -> std::io::Error {
        if self.saved {
            return cause;
        }
        self.saved = true;
        let failure = save_report_file_to_recovery::<N>(
            self.inner.get_ref(),
            self.inner.buffer(),
            in_flight,
            &self.dest,
            cause.to_string(),
        );
        std::io::Error::new(cause.kind(), failure.into_message())
    }
}

impl<N: Names> std::io::Write for TraceFileWriter<N> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        #[cfg(any(test, feature = "test-hook"))]
        if fault_seam::trace_note_write(bytes) {
            // The seam records every handed byte (the exact oracle)
            // and fails this write before anything lands: nothing
            // reaches the buffer, so the save below must carry the
            // rejected in-flight input itself.
            let error = std::io::Error::new(std::io::ErrorKind::StorageFull, "trace seam write");
            return Err(self.noted_error(bytes, error));
        }
        match self.inner.write(bytes) {
            Ok(n) => Ok(n),
            Err(error) => Err(self.noted_error(bytes, error)),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        #[cfg(any(test, feature = "test-hook"))]
        if fault_seam::trace_note_flush() {
            let error = std::io::Error::new(std::io::ErrorKind::StorageFull, "trace seam flush");
            return Err(self.noted_error(b"", error));
        }
        match self.inner.flush() {
            Ok(()) => Ok(()),
            Err(error) => Err(self.noted_error(b"", error)),
        }
    }
}

impl<N: Names> FinishReportStream for TraceFileWriter<N> {
    /// Ends the stream through the same write-or-recover flush as
    /// every mid-stream flush, so a final failure saves with the
    /// typed note instead of dying silently in the destructor.
    fn finish(&mut self) -> std::io::Result<()> {
        #[cfg(any(test, feature = "test-hook"))]
        {
            self.finished = true;
        }
        std::io::Write::flush(self)
    }
}

#[cfg(any(test, feature = "test-hook"))]
impl<N: Names> Drop for TraceFileWriter<N> {
    /// Test-build pin: a report sink dropped without `finish` is a
    /// lost-tail bug (destructor flush errors are ignored), so the
    /// test fails loudly. Production keeps the silent best-effort
    /// destructor backstop.
    fn drop(&mut self) {
        debug_assert!(
            self.finished,
            "a trace report sink must end with finish(), never drop"
        );
    }
}

impl FinishReportStream for Vec<u8> {
    /// Memory sinks hold every byte already; nothing to flush.
    fn finish(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl FinishReportStream for std::io::Sink {
    /// The discard sink drops by design; finishing is a no-op.
    fn finish(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Runs a trace `-o` stream's whole lifetime inside one scope: the
/// sink is constructed here (the constructor is private, so no other
/// production code can hold one) and `finish` ALWAYS runs after the
/// body — whatever it returned (`Ok`, `Err`, early return via `?`) —
/// through the same write-or-recover routine as mid-stream writes.
/// Neither outcome masks the other: a body error propagates when the
/// finish lands, a finish failure propagates when the body succeeded,
/// and when both fail the finish joins the body error (the typed
/// note survives in the chain). The exit reflects the worse outcome:
/// `Ok` only when both succeeded.
pub fn with_trace_file_sink<N: Names, T>(
    out: Option<(PathBuf, std::io::BufWriter<std::fs::File>)>,
    body: impl FnOnce(&mut Option<TraceFileWriter<N>>) -> anyhow::Result<T>,
) -> anyhow::Result<T> {
    let mut sink = out.map(|(dest, file)| TraceFileWriter::new(file, dest));
    let body = body(&mut sink);
    let finish = sink.as_mut().map(FinishReportStream::finish);
    match (body, finish) {
        (Ok(value), None) | (Ok(value), Some(Ok(()))) => Ok(value),
        (Ok(_), Some(Err(finish))) => {
            Err(anyhow::Error::new(finish).context("finishing trace output file"))
        }
        (Err(error), None) | (Err(error), Some(Ok(()))) => Err(error),
        (Err(error), Some(Err(finish))) => {
            Err(error.context(format!("trace output finish also failed: {finish:#}")))
        }
    }
}
