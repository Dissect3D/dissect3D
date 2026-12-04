//! 2026-12-04 regression (FEAT-07a feature-gate reopen, F1): `POST
//! /v1/operations` was not commit-capable. Both kinds commit durably before
//! their reply (CT-OPERATIONS §1 and §3: "durable commit before
//! acknowledgement"; accepted operations outlive the client). `models.unload`
//! accepts on an engine-owned task and `engine.shutdown` on a blocking
//! handoff, so a slow acceptance could commit after the request timeout had
//! already answered a fabricated retryable `503 busy` (WE-P06/5). The
//! connection deadline still bounds the transport.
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
