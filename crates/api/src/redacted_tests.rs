use super::*;

#[test]
fn redacted_representations_exclude_the_canary() {
    let raw = RedactedString::from("prep-secret-canary");
    assert_eq!(raw.expose_secret(), "prep-secret-canary");
    assert_eq!(format!("{raw:?}"), "<redacted>");
    assert_eq!(format!("{raw}"), "<redacted>");
    let safe = SerdeRedactedString::from(raw);
    assert_eq!(format!("{safe:?}"), "<redacted>");
    assert_eq!(serde_json::to_value(&safe).unwrap(), "[redacted]");
    assert_eq!(format!("{safe}"), "<redacted>");
}
