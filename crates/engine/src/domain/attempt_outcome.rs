//! Terminal execution vocabulary shared by Store and execution.

/// External stop request delivered on a `watch` channel. A deadline is not a
/// stop intent: expiry is the supervisor's own typed failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StopIntent {
    Continue,
    /// Durable user cancellation is already committed (`cancel_requested`).
    UserCancel,
    /// The shutdown barrier is committed.
    EngineShutdown,
}

/// Why an attempt ended without a publishable candidate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AttemptEnd {
    DeadlineExceeded,
    ProtocolError,
    LaunchFailed,
    /// Declared load/execution failure, rejection, crash or early exit.
    WorkerFailed,
    /// The worker declared `out_of_memory` on its granted device (CR-WK-02).
    OutOfMemory,
    /// The worker declared `device_lost` on its granted device (CR-WK-02).
    DeviceLost,
    /// A candidate arrived but termination could not be established.
    CleanupUnconfirmed,
    Stopped(StopIntent),
    /// After confirmed cleanup, independent validation refused the candidate
    /// (decision 2026-11-23: `result_validation_failed`).
    ResultValidationFailed,
    /// After confirmed cleanup, engine-side capture, input integrity,
    /// preparation or commit storage failed with no committed result
    /// (decision 2026-11-23: `result_storage_failed`).
    ResultStorageFailed,
    /// The worker used an accelerator CPU fallback its runtime did not declare
    /// (`MI-012`, `CR-JL-02`): `undeclared_cpu_fallback`, never retryable.
    UndeclaredCpuFallback,
    /// The offline guard intercepted a Python outbound connection (`MI-007`,
    /// `CR-JL-04`): `network_denied`, never retryable.
    NetworkDenied,
    /// Negotiated release denial following a provisional candidate.
    ReleaseNetworkDenied,
    /// A local asset, weight or import was missing offline (`MI-007`,
    /// `CR-JL-04`): `offline_dependency_missing`, never retryable.
    OfflineDependencyMissing,
}
