//! Tests for output failures after a command succeeds. If writing to stdout
//! fails, stderr can still report a known acceptance. Other successes carry
//! no acceptance data.

use crate::output::stream_faults::{capture_stderr, fail_stdout};
use crate::run_connected_command;

const SUB_ID: &str = "sub_53535353535353535353535353535353";

#[test]
fn f5_accepted_outcome_with_failed_stdout_exits_19_and_names_the_recovery_identity() {
    for json in [false, true] {
        let stderr = capture_stderr();
        fail_stdout();
        let data = serde_json::json!({
            "accepted": true,
            "sub_id": SUB_ID,
            "job_id": "job_00000000000000000000000000000002",
        });

        assert_eq!(run_connected_command("jobs submit", Ok(data), json), 19);
        let text = stderr.text();
        assert!(
            text.contains("The job was accepted"),
            "json={json}: {text:?}"
        );
        assert!(text.contains(SUB_ID), "json={json}: {text:?}");
    }
}

#[test]
fn f6_non_accepted_success_with_failed_stdout_exits_19_without_an_acceptance_claim() {
    for data in [
        serde_json::json!({ "running": true }),
        serde_json::json!({ "accepted": false, "sub_id": SUB_ID }),
    ] {
        let stderr = capture_stderr();
        fail_stdout();

        assert_eq!(run_connected_command("engine status", Ok(data), false), 19);
        let text = stderr.text();
        assert!(!text.to_ascii_lowercase().contains("accepted"), "{text:?}");
        assert!(!text.contains(SUB_ID), "{text:?}");
    }
}
