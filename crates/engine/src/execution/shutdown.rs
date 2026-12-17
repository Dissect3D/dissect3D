//! Cooperative cancellation and native tree termination share the remaining
//! time in the engine's 5,000 ms shutdown budget. Expiry leaves cleanup
//! unconfirmed and never extends the deadline.
use std::time::{Duration, Instant};
use tokio::sync::watch;

/// Time kept back for the outcome write and the final store/session
/// completion after the workers are stopped.
pub(crate) const COMPLETION_RESERVE: Duration = Duration::from_millis(250);

#[derive(Debug, Default)]
pub(crate) struct ShutdownClock(watch::Sender<Option<Instant>>);
impl ShutdownClock {
    /// Start shutdown with the core deadline. The first deadline stays.
    pub(crate) fn begin(&self, deadline: Instant) {
        self.0.send_if_modified(|current| {
            if current.is_some() {
                return false;
            }
            *current = Some(deadline);
            true
        });
    }
    pub(crate) fn deadline(&self) -> Option<Instant> {
        *self.0.borrow()
    }
    pub(crate) async fn started(&self) -> Instant {
        let mut change = self.0.subscribe();
        loop {
            if let Some(deadline) = *change.borrow_and_update() {
                return deadline;
            }
            let _ = change.changed().await;
        }
    }
    pub(crate) fn cap_deadline(&self, deadline: Instant) -> Instant {
        self.deadline().map_or(deadline, |shutdown| {
            deadline.min(shutdown.checked_sub(COMPLETION_RESERVE).unwrap_or(shutdown))
        })
    }
    /// Bound a running phase even if shutdown begins while it is in flight.
    pub(crate) async fn within<T>(
        &self,
        deadline: Instant,
        work: impl std::future::Future<Output = T>,
    ) -> Option<T> {
        let expired = async {
            tokio::select! {
                () = tokio::time::sleep_until(self.cap_deadline(deadline).into()) => {},
                _ = self.started() => {
                    tokio::time::sleep_until(self.cap_deadline(deadline).into()).await;
                }
            }
        };
        tokio::select! {
            biased;
            () = expired => None,
            output = work => (Instant::now() < self.cap_deadline(deadline)).then_some(output),
        }
    }
    /// `bound`, capped by what remains before the deadline minus the
    /// completion reserve. Without a shutdown it is `bound` unchanged.
    pub(crate) fn cap(&self, bound: Duration) -> Duration {
        match self.deadline() {
            Some(deadline) => bound.min(
                deadline
                    .saturating_duration_since(Instant::now())
                    .saturating_sub(COMPLETION_RESERVE),
            ),
            None => bound,
        }
    }
    /// A cooperative phase gets at most half of what remains, so external
    /// termination, which always follows, keeps the other half.
    pub(crate) fn cap_cooperative(&self, bound: Duration) -> Duration {
        match self.deadline() {
            Some(_) => bound.min(self.cap(Duration::MAX) / 2),
            None => bound,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn phases_are_capped_by_the_remaining_shared_deadline() {
        let clock = ShutdownClock::default();
        assert_eq!(clock.cap(Duration::from_secs(5)), Duration::from_secs(5));
        clock.begin(Instant::now() + Duration::from_secs(1));
        let capped = clock.cap(Duration::from_secs(5));
        assert!(capped <= Duration::from_millis(750), "{capped:?}");
        assert!(capped > Duration::from_millis(500), "{capped:?}");
        // A later deadline never extends the first one.
        clock.begin(Instant::now() + Duration::from_secs(60));
        assert!(clock.cap(Duration::from_secs(5)) <= Duration::from_millis(750));
        // A passed deadline leaves no time, never a negative or full bound.
        let late = ShutdownClock::default();
        late.begin(Instant::now());
        assert_eq!(late.cap(Duration::from_secs(5)), Duration::ZERO);
        // Cooperation keeps half of the remaining time for termination.
        let half = ShutdownClock::default();
        assert_eq!(
            half.cap_cooperative(Duration::from_secs(2)),
            Duration::from_secs(2)
        );
        half.begin(Instant::now() + Duration::from_millis(1250));
        let cooperative = half.cap_cooperative(Duration::from_secs(2));
        assert!(cooperative <= Duration::from_millis(500), "{cooperative:?}");
    }
}
