//! Keep the shared client and CLI defaults aligned. The client once waited
//! twice as long as the CLI to connect when no preference was supplied.
#![cfg(feature = "client")]

use dissect3d_api::{ClientLimits, DEFAULT_CONNECT_TIMEOUT_MS, DEFAULT_READ_TIMEOUT_MS};
use std::time::Duration;

#[test]
fn shared_client_defaults_follow_the_cli_surface_contract() {
    assert_eq!(DEFAULT_CONNECT_TIMEOUT_MS, 1_000);
    assert_eq!(DEFAULT_READ_TIMEOUT_MS, 5_000);
    let limits = ClientLimits::default();
    assert_eq!(limits.connect_timeout, Duration::from_millis(1_000));
    assert_eq!(limits.request_timeout, Duration::from_millis(5_000));
    assert_eq!(limits.read_attempts, 1);
}
