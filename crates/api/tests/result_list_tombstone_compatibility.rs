use dissect3d_api::{ResultAvailability, decode_result_page};
use serde::Deserialize;

#[test]
fn a_mixed_result_page_requires_the_storage_lifecycle_reader()
-> Result<(), Box<dyn std::error::Error>> {
    // The pre-lifecycle rp-0.1 reader used this closed availability enum.
    #[derive(Deserialize)]
    #[serde(rename_all = "snake_case")]
    enum EarlierAvailability {
        Available,
        Unavailable,
        IntegrityFault,
    }
    #[derive(Deserialize)]
    struct EarlierPage {
        items: Vec<EarlierSummary>,
    }
    #[derive(Deserialize)]
    struct EarlierSummary {
        #[serde(rename = "availability")]
        _availability: EarlierAvailability,
    }

    let mixed = r#"{
        "api_version": "1.0",
        "result_contract": "rp-0.1",
        "items": [
            {
                "result_id": "res_00000000000000000000000000000001",
                "job_id": "job_00000000000000000000000000000001",
                "attempt_id": "att_00000000000000000000000000000001",
                "published_at_ms": 12,
                "availability": "available"
            },
            {
                "result_id": "res_00000000000000000000000000000002",
                "job_id": "job_00000000000000000000000000000002",
                "attempt_id": "att_00000000000000000000000000000002",
                "published_at_ms": 10,
                "availability": "deleted"
            }
        ],
        "next_cursor": null,
        "truncated": false
    }"#;
    let prior = mixed.replace("\"deleted\"", "\"unavailable\"");
    assert_eq!(serde_json::from_str::<EarlierPage>(&prior)?.items.len(), 2);
    assert!(serde_json::from_str::<EarlierPage>(mixed).is_err());

    let page = decode_result_page(mixed.as_bytes())?;
    let availability = page
        .items
        .into_iter()
        .map(|item| item.availability)
        .collect::<Vec<_>>();
    assert_eq!(
        availability,
        [ResultAvailability::Available, ResultAvailability::Deleted]
    );
    Ok(())
}
