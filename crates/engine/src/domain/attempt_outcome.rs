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
    /// The worker declared `out_of_memory` on its granted device.
    OutOfMemory,
    /// The worker declared `device_lost` on its granted device.
    DeviceLost,
    /// A candidate arrived but termination could not be established.
    CleanupUnconfirmed,
    Stopped(StopIntent),
    /// After confirmed cleanup, independent validation refused the candidate.
    /// The public failure code is `result_validation_failed`.
    ResultValidationFailed,
    /// After confirmed cleanup, engine-side capture, input integrity,
    /// preparation or commit storage failed with no committed result.
    /// The public failure code is `result_storage_failed`.
    ResultStorageFailed,
    /// The worker fell back to CPU without a runtime declaration permitting it.
    /// The failure `undeclared_cpu_fallback` cannot be retried.
    UndeclaredCpuFallback,
    /// The offline guard intercepted a Python outbound connection.
    /// The failure `network_denied` cannot be retried.
    NetworkDenied,
    /// Negotiated release denial following a provisional candidate.
    ReleaseNetworkDenied,
    /// A local asset, weight or import was missing offline.
    /// The failure `offline_dependency_missing` cannot be retried.
    OfflineDependencyMissing,
}
