//! `models.unload` accepts on an engine-owned task and `engine.shutdown` on
//! a blocking handoff. Both may commit after the service timeout, so the
//! route waits for the real outcome instead of returning a retryable
//! `503 busy`. The connection deadline still bounds the transport.
use super::*;

#[test]
fn every_operation_create_is_commit_capable() {
    assert!(commit_capable(&Method::POST, "/v1/operations"));
    // Reads of an operation commit nothing and keep the request timeout.
    for (method, path) in [
        (Method::GET, "/v1/operations"),
        (
            Method::GET,
            "/v1/operations/op_0123456789abcdef0123456789abcdef",
        ),
        (
            Method::POST,
            "/v1/operations/op_0123456789abcdef0123456789abcdef",
        ),
        (Method::POST, "/v1/operations/"),
    ] {
        assert!(!commit_capable(&method, path), "{method} {path}");
    }
}
