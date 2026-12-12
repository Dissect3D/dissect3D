//! The engine's single device-probe slot (FEAT-07b T-01): at most one probe
//! child runs at a time. Ordinary blocking refreshes wait on a condition
//! variable. Evidence callers wait asynchronously, without occupying a
//! blocking thread, and give up at their absolute deadline. A permit is
//! released only when dropped, so a probe whose caller stopped waiting keeps
//! the slot until its child has finished and been cleaned up.
use std::pin::pin;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use tokio::sync::Notify;

pub(super) struct ProbeSlot {
    busy: Mutex<bool>,
    /// Wakes blocking waiters.
    freed: Condvar,
    /// Wakes async waiters.
    wake: Notify,
}

/// Exclusive use of the probe slot until dropped.
pub(super) struct SlotPermit(Arc<ProbeSlot>);

impl ProbeSlot {
    pub(super) fn new() -> Arc<Self> {
        Arc::new(Self {
            busy: Mutex::new(false),
            freed: Condvar::new(),
            wake: Notify::new(),
        })
    }

    fn busy(&self) -> MutexGuard<'_, bool> {
        self.busy.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn try_take(self: &Arc<Self>) -> Option<SlotPermit> {
        let mut busy = self.busy();
        if *busy {
            return None;
        }
        *busy = true;
        Some(SlotPermit(Arc::clone(self)))
    }

    /// Wait as long as the current probe takes; call off async executors.
    pub(super) fn take_blocking(self: &Arc<Self>) -> SlotPermit {
        let mut busy = self.busy();
        while *busy {
            busy = self
                .freed
                .wait(busy)
                .unwrap_or_else(PoisonError::into_inner);
        }
        *busy = true;
        SlotPermit(Arc::clone(self))
    }

    /// Wait without blocking a thread until the slot is free or `deadline`
    /// passes. Dropping the future abandons the wait and takes nothing.
    pub(super) async fn take_until(
        self: &Arc<Self>,
        deadline: tokio::time::Instant,
    ) -> Option<SlotPermit> {
        loop {
            let mut notified = pin!(self.wake.notified());
            // Registered before the check, so a release in between still wakes us.
            notified.as_mut().enable();
            if let Some(permit) = self.try_take() {
                return Some(permit);
            }
            if tokio::time::timeout_at(deadline, notified).await.is_err() {
                return None;
            }
        }
    }
}

impl Drop for SlotPermit {
    fn drop(&mut self) {
        *self.0.busy() = false;
        self.0.freed.notify_one();
        self.0.wake.notify_one();
    }
}
