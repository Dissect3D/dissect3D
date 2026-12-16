use super::{
    DiagnosticCapture, OfflineGuard, ShutdownClock, drain_diagnostics,
    finish_qualification_diagnostics,
};
use std::sync::Mutex;
use std::time::{Duration, Instant};

const GUARD: &[u8] = b"dissect3d-offline-guard {\"hf_hub_offline\":true,\"transformers_offline\":true,\"offline_mode\":true,\"network_denied\":true,\"intercepted\":0}\n";

#[tokio::test]
async fn stdout_cannot_supply_offline_guard_evidence() {
    let stderr = Mutex::new(DiagnosticCapture::default());
    assert!(drain_diagnostics(GUARD, None).await);
    assert!(drain_diagnostics(&b"stderr noise\n"[..], Some(&stderr)).await);
    assert!(OfflineGuard::from_diagnostics(stderr.lock().unwrap().retained()).is_none());
    assert!(drain_diagnostics(GUARD, Some(&stderr)).await);
    assert_eq!(
        OfflineGuard::from_diagnostics(stderr.lock().unwrap().retained())
            .unwrap()
            .intercepted,
        0
    );
}

#[tokio::test]
async fn incomplete_diagnostics_withhold_even_a_valid_guard_prefix() {
    let stderr = Mutex::new(DiagnosticCapture::default());
    stderr.lock().unwrap().capture(GUARD);
    let shutdown = ShutdownClock::default();
    for complete in [true, false] {
        let mut output = tokio::spawn(async { true });
        let mut diagnostics = tokio::spawn(async move { complete });
        let (clean, guard) = finish_qualification_diagnostics(
            Instant::now() + Duration::from_secs(1),
            &shutdown,
            &mut diagnostics,
            &mut output,
            &stderr,
        )
        .await;
        assert_eq!((clean, guard.is_some()), (complete, complete));
    }
    let mut output = tokio::spawn(async { true });
    let mut diagnostics = tokio::spawn(std::future::pending::<bool>());
    let (clean, guard) = finish_qualification_diagnostics(
        Instant::now() + Duration::from_millis(5),
        &shutdown,
        &mut diagnostics,
        &mut output,
        &stderr,
    )
    .await;
    diagnostics.abort();
    assert!(!clean && guard.is_none());

    stderr.lock().unwrap().capture(&vec![b'X'; 1_048_577]);
    let mut output = tokio::spawn(async { true });
    let mut diagnostics = tokio::spawn(async { true });
    let (clean, guard) = finish_qualification_diagnostics(
        Instant::now() + Duration::from_secs(1),
        &shutdown,
        &mut diagnostics,
        &mut output,
        &stderr,
    )
    .await;
    assert!(!clean && guard.is_none());
}
