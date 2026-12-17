//! An attempt-specific attestation issued before spawn or after `NotStarted`.

#[derive(Debug)]
pub(crate) struct NeverLaunched(String);

impl NeverLaunched {
    pub(super) fn new(attempt_id: &str) -> Self {
        Self(attempt_id.to_owned())
    }

    pub(crate) fn covers(&self, attempt_id: &str) -> bool {
        self.0 == attempt_id
    }

    #[cfg(test)]
    pub(crate) fn for_test(attempt_id: &str) -> Self {
        Self::new(attempt_id)
    }
}
