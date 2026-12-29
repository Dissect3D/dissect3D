//! Exercise wire claims through the same retained-file capture as generated parts.
use super::*;
use crate::worker_protocol::{WorkerReport, decode_inbound, tests};
use serde_json::{Value, json};

fn capture(a: &Attempt, files: Value) -> Result<ClosedPartSetCandidate, PublicationError> {
    a.write("mesh.obj", MESH);
    a.write("output.json", DESCRIPTION);
    let line = tests::frame(
        "candidate",
        json!({"description_handle":"output.json","files":files}),
        &[
            ("job_id", tests::JOB.into()),
            ("attempt_id", tests::ATT.into()),
        ],
    );
    let WorkerReport::Candidate(report) = decode_inbound(&line).unwrap().report else {
        panic!("expected candidate");
    };
    capture_part_set_candidate(
        &a.dispatch,
        &report,
        &a.cleanup(),
        &a.staging,
        Instant::now() + Duration::from_secs(15),
    )
}

#[test]
fn decoded_part_set_report_must_match_the_staged_files_exactly() {
    let _serial = SERIAL.lock().unwrap_or_else(|p| p.into_inner());
    let a = attempt();
    let mesh = json!({"relative_name":"mesh.obj","byte_length":MESH.len(),"sha256":hex(MESH)});
    let valid = capture(&a, json!([mesh])).unwrap();
    assert_eq!(valid.description, DESCRIPTION);
    assert_eq!(valid.files.len(), 1);
    assert_eq!(valid.files["mesh.obj"].length, MESH.len() as u64);
    assert_eq!(valid.files["mesh.obj"].sha256[..], Sha256::digest(MESH)[..]);

    let mut missing = mesh.clone();
    missing["relative_name"] = json!("missing.obj");
    let mut wrong_length = mesh.clone();
    wrong_length["byte_length"] = json!(MESH.len() + 1);
    let mut substituted = mesh.clone();
    substituted["sha256"] = json!(hex(&[b'x'; MESH.len()]));
    for files in [
        json!([mesh, missing]),
        json!([missing]),
        json!([mesh, mesh]),
        json!([wrong_length]),
        json!([substituted]),
    ] {
        assert!(
            matches!(
                capture(&attempt(), files.clone()),
                Err(PublicationError::InvalidCandidate)
            ),
            "accepted or misclassified {files}"
        );
    }
}
