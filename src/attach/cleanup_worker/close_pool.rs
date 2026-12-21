//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach/cleanup_worker.rs

use super::*;

pub(crate) type CloseSlot<T> = Arc<Mutex<T>>;

pub(super) type CloseOperation<T> = Arc<dyn Fn(&mut T) -> Result<(), String> + Send + Sync>;

pub(super) type CloseTask = Box<dyn FnOnce() + Send>;

pub(crate) struct CloseResult<T> {
    pub(crate) slot: CloseSlot<T>,
    pub(crate) result: Result<(), String>,
}

/// Three empty helpers plus their owning coordinator close at most four
/// payloads. The coordinator retains every slot until actual results return.
/// A slot owns its original file leases through panic and inner destruction.
pub(crate) struct ClosePool<T> {
    pub(super) senders: Vec<mpsc::SyncSender<CloseSlot<T>>>,
    pub(super) results: mpsc::Receiver<CloseResult<T>>,
    pub(super) helpers: Vec<std::thread::JoinHandle<()>>,
    pub(super) operation: CloseOperation<T>,
    pub(super) broken: Option<String>,
}

impl<T: Send + 'static> ClosePool<T> {
    pub(crate) fn start(operation: CloseOperation<T>) -> Result<Self, String> {
        Self::start_with(operation, |task| {
            std::thread::Builder::new()
                .name("p11scope-close".into())
                .spawn(task)
        })
    }

    pub(crate) fn start_with(
        operation: CloseOperation<T>,
        mut spawn: impl FnMut(CloseTask) -> std::io::Result<std::thread::JoinHandle<()>>,
    ) -> Result<Self, String> {
        let (results_tx, results) = mpsc::channel();
        let mut pool = Self {
            senders: Vec::new(),
            results,
            helpers: Vec::new(),
            operation,
            broken: None,
        };
        for _ in 0..3 {
            let (sender, receiver) = mpsc::sync_channel(1);
            let operation = Arc::clone(&pool.operation);
            let results = results_tx.clone();
            let task = Box::new(move || {
                while let Ok(slot) = receiver.recv() {
                    let result = invoke_close(&slot, &operation);
                    if results.send(CloseResult { slot, result }).is_err() {
                        break;
                    }
                }
            });
            match spawn(task) {
                Ok(helper) => {
                    pool.senders.push(sender);
                    pool.helpers.push(helper);
                }
                Err(error) => {
                    // No payload has entered any helper. Drop joins only the
                    // already-started empty helpers, leaving owner custody.
                    return Err(format!("owned closer helper failed to start: {error}"));
                }
            }
        }
        Ok(pool)
    }

    pub(crate) fn close_chunk(&mut self, slots: &[CloseSlot<T>]) -> Vec<CloseResult<T>> {
        assert!(!slots.is_empty() && slots.len() <= 4);
        if let Some(error) = &self.broken {
            return slots
                .iter()
                .map(|slot| CloseResult {
                    slot: Arc::clone(slot),
                    result: Err(error.clone()),
                })
                .collect();
        }
        let mut waiting = Vec::new();
        let mut returned = Vec::new();
        for (sender, slot) in self.senders.iter().zip(&slots[..slots.len() - 1]) {
            if sender.send(Arc::clone(slot)).is_err() {
                self.broken = Some("owned closer dispatch failed; payload remains retained".into());
                break;
            }
            waiting.push(Arc::clone(slot));
        }
        if self.broken.is_none() {
            let slot = slots.last().unwrap();
            returned.push(CloseResult {
                slot: Arc::clone(slot),
                result: invoke_close(slot, &self.operation),
            });
        }
        while !waiting.is_empty() && self.broken.is_none() {
            match self.results.recv_timeout(Duration::from_millis(50)) {
                Ok(result) => {
                    if let Some(index) = waiting
                        .iter()
                        .position(|slot| Arc::ptr_eq(slot, &result.slot))
                    {
                        waiting.swap_remove(index);
                        returned.push(result);
                    } else {
                        self.broken = Some("owned closer returned a foreign result".into());
                    }
                }
                Err(mpsc::RecvTimeoutError::Timeout)
                    if self.helpers.iter().all(|helper| !helper.is_finished()) => {}
                Err(_) => self.broken = Some("owned closer ended without a returned result".into()),
            }
        }
        if self.broken.is_some() {
            self.finish_helpers();
            // Join first: a dispatch/worker failure cannot leave an in-flight
            // destructor behind while a later detach rank starts.
            while let Ok(result) = self.results.try_recv() {
                if slots.iter().any(|slot| Arc::ptr_eq(slot, &result.slot))
                    && !returned
                        .iter()
                        .any(|prior| Arc::ptr_eq(&prior.slot, &result.slot))
                {
                    returned.push(result);
                }
            }
            for slot in slots {
                if !returned
                    .iter()
                    .any(|result| Arc::ptr_eq(slot, &result.slot))
                {
                    returned.push(CloseResult {
                        slot: Arc::clone(slot),
                        result: Err(self.broken.as_ref().unwrap().clone()),
                    });
                }
            }
        }
        returned
    }
}

impl<T> ClosePool<T> {
    pub(super) fn finish_helpers(&mut self) {
        self.senders.clear();
        for helper in self.helpers.drain(..) {
            if helper.join().is_err() {
                self.broken
                    .get_or_insert_with(|| "owned closer helper panicked".into());
            }
        }
    }
}

impl<T> Drop for ClosePool<T> {
    fn drop(&mut self) {
        self.finish_helpers();
    }
}

pub(super) fn invoke_close<T>(
    slot: &CloseSlot<T>,
    operation: &CloseOperation<T>,
) -> Result<(), String> {
    let mut item = slot
        .lock()
        .map_err(|_| "owned close slot is poisoned".to_string())?;
    match catch_unwind(AssertUnwindSafe(|| operation(&mut item))) {
        Ok(result) => result,
        Err(payload) => {
            let message = payload
                .downcast_ref::<&str>()
                .copied()
                .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
                .unwrap_or("non-string panic");
            Err(format!("owned detach panicked: {message}"))
        }
    }
}
